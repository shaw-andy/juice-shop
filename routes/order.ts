/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import path from 'node:path'
import config from 'config'
import { Op, literal } from 'sequelize'
import { type Request, type Response, type NextFunction } from 'express'

import { challenges, products } from '../data/datacache'
import * as challengeUtils from '../lib/challengeUtils'
import { BasketItemModel } from '../models/basketitem'
import { DeliveryModel } from '../models/delivery'
import { QuantityModel } from '../models/quantity'
import { ProductModel } from '../models/product'
import { BasketModel } from '../models/basket'
import { WalletModel } from '../models/wallet'
import * as security from '../lib/insecurity'
import * as utils from '../lib/utils'
import * as db from '../data/mongodb'

interface Product {
  quantity: number
  id?: number
  name: string
  price: number
  total: number
  bonus: number
}

interface OrderLine {
  basketItemId: number
  productId: number
  quantity: number
  product: Product
}

class CheckoutRejected extends Error {
  constructor (readonly status: number, message: string) {
    super(message)
  }
}

// SQLite allows one writer, and an in-memory database shares a single connection
// between all transactions, so checkout claims must not run concurrently.
let checkoutQueue: Promise<unknown> = Promise.resolve()
async function serializeCheckout<T> (task: () => Promise<T>): Promise<T> {
  const run = checkoutQueue.then(task, task)
  checkoutQueue = run.catch(() => {})
  return await run
}

async function claimBasket (basket: BasketModel, lines: OrderLine[], walletCharge: number | null, totalPoints: number, req: Request) {
  const sequelize = BasketItemModel.sequelize
  if (sequelize == null) throw new Error('Database is not initialized.')
  await serializeCheckout(async () => {
    await sequelize.transaction(async (transaction) => {
      const removed = await BasketItemModel.destroy({ where: { BasketId: basket.id, id: lines.map(line => line.basketItemId) }, transaction })
      if (removed !== lines.length) {
        throw new CheckoutRejected(409, req.__('This basket has already been checked out.'))
      }
      for (const line of lines) {
        if (!Number.isInteger(line.quantity)) throw new Error('Invalid basket item quantity.')
        const [updated] = await QuantityModel.update(
          { quantity: literal(`quantity - (${line.quantity})`) },
          { where: { ProductId: line.productId, quantity: { [Op.gte]: line.quantity } }, transaction }
        )
        if (updated !== 1 && await QuantityModel.count({ where: { ProductId: line.productId }, transaction }) > 0) {
          throw new CheckoutRejected(400, req.__('We are out of stock! Sorry for the inconvenience.'))
        }
      }
      if (req.body.UserId) {
        if (walletCharge !== null) {
          const wallet = await WalletModel.findOne({ where: { UserId: req.body.UserId }, transaction })
          if ((wallet == null) || wallet.balance < walletCharge) {
            throw new Error('Insufficient wallet balance.')
          }
          await WalletModel.decrement({ balance: walletCharge }, { where: { UserId: req.body.UserId }, transaction })
        }
        await WalletModel.increment({ balance: totalPoints }, { where: { UserId: req.body.UserId }, transaction })
      }
      await basket.update({ coupon: null }, { transaction })
    })
  })
}

export function placeOrder () {
  return (req: Request, res: Response, next: NextFunction) => {
    const id = req.params.id
    BasketModel.findOne({ where: { id }, include: [{ model: ProductModel, paranoid: false, as: 'Products' }] })
      .then(async (basket: BasketModel | null) => {
        if (basket != null) {
          const customer = security.authenticatedUsers.from(req)
          const email = customer ? customer.data ? customer.data.email : '' : ''
          const orderId = security.hash(email).slice(0, 4) + '-' + utils.randomHexString(16)
          const pdfFile = `order_${orderId}.pdf`
          const date = new Date().toJSON().slice(0, 10)

          let totalPrice = 0
          const lines: OrderLine[] = []
          let totalPoints = 0
          for (const { BasketItem, price, deluxePrice, name, id } of basket.Products ?? []) {
            if (BasketItem != null) {
              challengeUtils.solveIf(challenges.christmasSpecialChallenge, () => { return BasketItem.ProductId === products.christmasSpecial.id })
              let itemPrice: number
              if (security.isDeluxe(req)) {
                itemPrice = deluxePrice
              } else {
                itemPrice = price
              }
              const itemTotal = itemPrice * BasketItem.quantity
              const itemBonus = Math.round(itemPrice / 10) * BasketItem.quantity
              const product = {
                quantity: BasketItem.quantity,
                id,
                name: req.__(name),
                price: itemPrice,
                total: itemTotal,
                bonus: itemBonus
              }
              lines.push({ basketItemId: BasketItem.id, productId: BasketItem.ProductId, quantity: BasketItem.quantity, product })
              totalPrice += itemTotal
              totalPoints += itemBonus
            }
          }
          const discount = calculateApplicableDiscount(basket, req) ?? 0
          let discountAmount = '0'
          if (discount > 0) {
            discountAmount = (totalPrice * (discount / 100)).toFixed(2)
            totalPrice -= parseFloat(discountAmount)
          }
          const deliveryMethod = {
            deluxePrice: 0,
            price: 0,
            eta: 5
          }
          if (req.body.orderDetails?.deliveryMethodId) {
            const deliveryMethodFromModel = await DeliveryModel.findOne({ where: { id: req.body.orderDetails.deliveryMethodId } })
            if (deliveryMethodFromModel != null) {
              deliveryMethod.deluxePrice = deliveryMethodFromModel.deluxePrice
              deliveryMethod.price = deliveryMethodFromModel.price
              deliveryMethod.eta = deliveryMethodFromModel.eta
            }
          }
          const deliveryAmount = security.isDeluxe(req) ? deliveryMethod.deluxePrice : deliveryMethod.price
          totalPrice += deliveryAmount

          const payingFromWallet = req.body.orderDetails && req.body.orderDetails.paymentId === 'wallet'
          try {
            await claimBasket(basket, lines, payingFromWallet ? totalPrice : null, totalPoints, req)
          } catch (error: unknown) {
            if (error instanceof CheckoutRejected) {
              res.status(error.status).json({ error: error.message })
            } else {
              next(error)
            }
            return
          }

          challengeUtils.solveIf(challenges.negativeOrderChallenge, () => { return totalPrice < 0 })

          const { default: PDFDocument } = await import('pdfkit')
          const doc = new PDFDocument()
          const fileWriter = doc.pipe(fs.createWriteStream(path.join('ftp/', pdfFile)))

          fileWriter.on('finish', () => {
            res.json({ orderConfirmation: orderId })
          })

          doc.font('Times-Roman').fontSize(40).text(config.get<string>('application.name'), { align: 'center' })
          doc.moveTo(70, 115).lineTo(540, 115).stroke()
          doc.moveTo(70, 120).lineTo(540, 120).stroke()
          doc.fontSize(20).moveDown()
          doc.font('Times-Roman').fontSize(20).text(req.__('Order Confirmation'), { align: 'center' })
          doc.fontSize(20).moveDown()
          doc.font('Times-Roman').fontSize(15).text(`${req.__('Customer')}: ${email}`, { align: 'left' })
          doc.font('Times-Roman').fontSize(15).text(`${req.__('Order')} #: ${orderId}`, { align: 'left' })
          doc.moveDown()
          doc.font('Times-Roman').fontSize(15).text(`${req.__('Date')}: ${date}`, { align: 'left' })
          doc.moveDown()
          doc.moveDown()
          for (const { product } of lines) {
            doc.text(`${product.quantity}x ${product.name} ${req.__('ea.')} ${product.price} = ${product.total}¤`)
            doc.moveDown()
          }
          doc.moveDown()
          if (discount > 0) {
            doc.text(discount + '% discount from coupon: -' + discountAmount + '¤')
            doc.moveDown()
          }
          doc.text(`${req.__('Delivery Price')}: ${deliveryAmount.toFixed(2)}¤`)
          doc.moveDown()
          doc.font('Helvetica-Bold').fontSize(20).text(`${req.__('Total Price')}: ${totalPrice.toFixed(2)}¤`)
          doc.moveDown()
          doc.font('Helvetica-Bold').fontSize(15).text(`${req.__('Bonus Points Earned')}: ${totalPoints}`)
          doc.font('Times-Roman').fontSize(15).text(`(${req.__('The bonus points from this order will be added 1:1 to your wallet ¤-fund for future purchases!')}`)
          doc.moveDown()
          doc.moveDown()
          doc.font('Times-Roman').fontSize(15).text(req.__('Thank you for your order!'))

          db.ordersCollection.insert({
            promotionalAmount: discountAmount,
            paymentId: req.body.orderDetails ? req.body.orderDetails.paymentId : null,
            addressId: req.body.orderDetails ? req.body.orderDetails.addressId : null,
            orderId,
            delivered: false,
            email: (email ? email.replace(/[aeiou]/gi, '*') : undefined),
            totalPrice,
            products: lines.map(line => line.product),
            bonus: totalPoints,
            deliveryPrice: deliveryAmount,
            eta: deliveryMethod.eta.toString()
          }).then(() => {
            doc.end()
          }).catch((error: unknown) => {
            next(error)
          })
        } else {
          next(new Error(`Basket with id=${id} does not exist.`))
        }
      }).catch((error: unknown) => {
        next(error)
      })
  }
}

function calculateApplicableDiscount (basket: BasketModel, req: Request) {
  const discount = security.discountFromCoupon(basket.coupon ?? undefined)
  if (discount) {
    challengeUtils.solveIf(challenges.forgedCouponChallenge, () => { return (discount ?? 0) >= 80 })
    return discount
  } else if (req.body.couponData) {
    const couponData = Buffer.from(req.body.couponData, 'base64').toString().split('-')
    const couponCode = couponData[0]
    const couponDate = Number(couponData[1])
    const campaign = campaigns[couponCode as keyof typeof campaigns]

    if (campaign && couponDate == campaign.validOn) { // eslint-disable-line eqeqeq
      challengeUtils.solveIf(challenges.manipulateClockChallenge, () => { return campaign.validOn < new Date().getTime() })
      return campaign.discount
    }
  }
  return 0
}

const campaigns = {
  WMNSDY2019: { validOn: new Date('Mar 08, 2019 00:00:00 GMT+0100').getTime(), discount: 75 },
  WMNSDY2020: { validOn: new Date('Mar 08, 2020 00:00:00 GMT+0100').getTime(), discount: 60 },
  WMNSDY2021: { validOn: new Date('Mar 08, 2021 00:00:00 GMT+0100').getTime(), discount: 60 },
  WMNSDY2022: { validOn: new Date('Mar 08, 2022 00:00:00 GMT+0100').getTime(), discount: 60 },
  WMNSDY2023: { validOn: new Date('Mar 08, 2023 00:00:00 GMT+0100').getTime(), discount: 60 },
  ORANGE2020: { validOn: new Date('May 04, 2020 00:00:00 GMT+0100').getTime(), discount: 50 },
  ORANGE2021: { validOn: new Date('May 04, 2021 00:00:00 GMT+0100').getTime(), discount: 40 },
  ORANGE2022: { validOn: new Date('May 04, 2022 00:00:00 GMT+0100').getTime(), discount: 40 },
  ORANGE2023: { validOn: new Date('May 04, 2023 00:00:00 GMT+0100').getTime(), discount: 40 }
}
