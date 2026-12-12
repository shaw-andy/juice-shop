/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, beforeEach, mock } from 'node:test'
import assert from 'node:assert/strict'
import { placeOrder } from '../../routes/order'
import { BasketModel } from '../../models/basket'
import { BasketItemModel } from '../../models/basketitem'
import { QuantityModel } from '../../models/quantity'
import { WalletModel } from '../../models/wallet'
import { CardModel } from '../../models/card'
import { DeliveryModel } from '../../models/delivery'
import * as db from '../../data/mongodb'
import * as security from '../../lib/insecurity'

void describe('order', () => {
  let req: any
  let res: any
  let next: any

  beforeEach(() => {
    req = { params: { id: '1' }, body: { orderDetails: { paymentId: '5' } }, headers: {}, __: mock.fn((s) => s), socket: { remoteAddress: '127.0.0.1' } }
    res = { json: mock.fn(), status: mock.fn(() => res) }
    next = mock.fn()
    // Reset mocks that might have been set globally or on models
    mock.restoreAll()
    mock.method(CardModel, 'findOne', async () => ({ id: 5 }))
    mock.method(WalletModel, 'increment', async () => {})
  })

  void it('should reject checkout without a signed-in user', async () => {
    mock.method(BasketModel, 'findOne', async () => ({ id: 1, Products: [], update: mock.fn() }))
    mock.method(security.authenticatedUsers, 'from', () => undefined)

    const p = new Promise((resolve) => {
      res.status = mock.fn((code: number) => { resolve(code); return res })
    })

    placeOrder()(req, res, next)
    assert.equal(await p, 401)
  })

  void it('should call next with error if the card does not belong to the signed-in user', async () => {
    const basket = {
      id: 1,
      Products: [{
        BasketItem: { ProductId: 1, quantity: 1 },
        price: 10,
        deluxePrice: 5,
        name: 'Product 1',
        id: 1
      }],
      update: mock.fn()
    }
    mock.method(BasketModel, 'findOne', async () => basket)
    mock.method(security.authenticatedUsers, 'from', () => ({ data: { id: 1, email: 'test@juice-sh.op' } }))
    const cardLookup = mock.method(CardModel, 'findOne', async () => null)
    const quantityLookup = mock.method(QuantityModel, 'findOne', async () => ({ quantity: 10 }))

    const p = new Promise((resolve) => {
      next = (err: any) => { resolve(err) }
    })

    placeOrder()(req, res, next)
    const err = await p as Error

    assert.match(err.message, /Invalid payment method/)
    assert.deepEqual(cardLookup.mock.calls[0].arguments[0], { where: { id: 5, UserId: 1 } })
    assert.equal(quantityLookup.mock.callCount(), 0)
  })

  void it('should call next with error if basket does not exist', async () => {
    mock.method(BasketModel, 'findOne', async () => null)

    const p = new Promise((resolve) => {
      next = (err: any) => { resolve(err) }
    })

    placeOrder()(req, res, next)
    const err = await p as Error

    assert.match(err.message, /Basket with id=1 does not exist/)
  })

  void it('should call next with error if QuantityModel.findOne fails', async () => {
    const basket = {
      id: 1,
      Products: [{
        BasketItem: { ProductId: 1, quantity: 1 },
        price: 10,
        deluxePrice: 5,
        name: 'Product 1',
        id: 1
      }],
      update: mock.fn()
    }
    mock.method(BasketModel, 'findOne', async () => basket)
    mock.method(security.authenticatedUsers, 'from', () => ({ data: { id: 1, email: 'test@juice-sh.op' } }))
    const error = new Error('Quantity error')
    mock.method(QuantityModel, 'findOne', async () => { throw error })

    const p = new Promise((resolve) => {
      next = (err: any) => { resolve(err) }
    })

    placeOrder()(req, res, next)
    const err = await p

    assert.equal(err, error)
  })

  void it('should call next with error if QuantityModel.update fails', async () => {
    const basket = {
      id: 1,
      Products: [{
        BasketItem: { ProductId: 1, quantity: 1 },
        price: 10,
        deluxePrice: 5,
        name: 'Product 1',
        id: 1
      }],
      update: mock.fn()
    }
    mock.method(BasketModel, 'findOne', async () => basket)
    mock.method(security.authenticatedUsers, 'from', () => ({ data: { id: 1, email: 'test@juice-sh.op' } }))
    mock.method(QuantityModel, 'findOne', async () => ({ quantity: 10 }))
    const error = new Error('Quantity update error')
    mock.method(QuantityModel, 'update', async () => { throw error })

    const p = new Promise((resolve) => {
      next = (err: any) => { resolve(err) }
    })

    placeOrder()(req, res, next)
    const err = await p

    assert.equal(err, error)
  })

  void it('should call next with error if the wallet debit fails', async () => {
    const basket = {
      id: 1,
      Products: [{
        BasketItem: { ProductId: 1, quantity: 1 },
        price: 100,
        deluxePrice: 100,
        name: 'Expensive Product',
        id: 1
      }],
      update: mock.fn()
    }
    mock.method(BasketModel, 'findOne', async () => basket)
    mock.method(security.authenticatedUsers, 'from', () => ({ data: { id: 1, email: 'test@juice-sh.op' } }))
    mock.method(QuantityModel, 'findOne', async () => ({ quantity: 10 }))
    mock.method(QuantityModel, 'update', async () => [1])
    req.body.UserId = 1
    req.body.orderDetails = { paymentId: 'wallet' }
    const error = new Error('Wallet decrement error')
    mock.method(WalletModel, 'update', async () => { throw error })

    const p = new Promise((resolve) => {
      next = (err: any) => { resolve(err) }
    })

    placeOrder()(req, res, next)
    const err = await p

    assert.equal(err, error)
  })

  void it('should call next with error if WalletModel.increment fails', async () => {
    const basket = {
      id: 1,
      Products: [{
        BasketItem: { ProductId: 1, quantity: 1 },
        price: 10,
        deluxePrice: 5,
        name: 'Product 1',
        id: 1
      }],
      update: mock.fn(),
      coupon: null
    }
    mock.method(BasketModel, 'findOne', async () => basket)
    mock.method(security.authenticatedUsers, 'from', () => ({ data: { id: 1, email: 'test@juice-sh.op' } }))
    mock.method(QuantityModel, 'findOne', async () => ({ quantity: 10 }))
    mock.method(QuantityModel, 'update', async () => [1])
    req.body.UserId = 1
    const error = new Error('Wallet increment error')
    mock.method(WalletModel, 'increment', async () => { throw error })

    const p = new Promise((resolve) => {
      next = (err: any) => { resolve(err) }
    })

    placeOrder()(req, res, next)
    const err = await p

    assert.equal(err, error)
  })

  void it('should call next with error if DeliveryModel.findOne fails', async () => {
    const basket = {
      id: 1,
      Products: [],
      update: mock.fn(),
      coupon: null
    }
    mock.method(BasketModel, 'findOne', async () => basket)
    mock.method(security.authenticatedUsers, 'from', () => ({ data: { id: 1, email: 'test@juice-sh.op' } }))
    req.body.orderDetails = { deliveryMethodId: 1 }
    const error = new Error('Delivery error')
    mock.method(DeliveryModel, 'findOne', async () => { throw error })

    const p = new Promise((resolve) => {
      next = (err: any) => { resolve(err) }
    })

    placeOrder()(req, res, next)
    const err = await p

    assert.equal(err, error)
  })

  void it('should call next with error if ordersCollection.insert fails', async () => {
    const basket = {
      id: 1,
      Products: [],
      update: mock.fn(),
      coupon: null
    }
    mock.method(BasketModel, 'findOne', async () => basket)
    mock.method(security.authenticatedUsers, 'from', () => ({ data: { id: 1, email: 'test@juice-sh.op' } }))
    const error = new Error('Insert error')
    mock.method(db.ordersCollection, 'insert', async () => { throw error })

    const p = new Promise((resolve) => {
      next = (err: any) => { resolve(err) }
    })

    placeOrder()(req, res, next)
    const err = await p

    assert.equal(err, error)
  })

  void it('should call next with error if BasketItemModel.destroy fails', async () => {
    const basket = {
      id: 1,
      Products: [],
      update: mock.fn(async () => {}),
      coupon: null
    }
    mock.method(BasketModel, 'findOne', async () => basket)
    mock.method(security.authenticatedUsers, 'from', () => ({ data: { id: 1, email: 'test@juice-sh.op' } }))
    const error = new Error('Destroy error')
    mock.method(BasketItemModel, 'destroy', async () => { throw error })
    mock.method(db.ordersCollection, 'insert', async () => {})

    const p = new Promise((resolve) => {
      next = (err: any) => { resolve(err) }
    })

    placeOrder()(req, res, next)
    const err = await p

    assert.equal(err, error)
  })

  void it('should handle base64 coupon data in calculateApplicableDiscount', async () => {
    const validOn = new Date('Mar 08, 2019 00:00:00 GMT+0100').getTime()
    const couponData = Buffer.from(`WMNSDY2019-${validOn}`).toString('base64')
    req.body.couponData = couponData

    const basket = {
      id: 1,
      Products: [],
      update: mock.fn(async () => {}),
      coupon: null
    }
    mock.method(BasketModel, 'findOne', async () => basket)
    mock.method(security.authenticatedUsers, 'from', () => ({ data: { id: 1, email: 'test@juice-sh.op' } }))
    mock.method(db.ordersCollection, 'insert', async () => {})
    mock.method(BasketItemModel, 'destroy', async () => {})
    mock.method(WalletModel, 'increment', async () => {})

    const p = new Promise((resolve) => {
      res.json = (data: any) => { resolve(data) }
    })

    placeOrder()(req, res, next)
    await p

    assert.ok(true)
  })

  void it('should call next with error if wallet balance is insufficient', async () => {
    const basket = {
      id: 1,
      Products: [{
        BasketItem: { ProductId: 1, quantity: 1 },
        price: 100,
        deluxePrice: 100,
        name: 'Expensive Product',
        id: 1
      }],
      update: mock.fn()
    }
    mock.method(BasketModel, 'findOne', async () => basket)
    mock.method(security.authenticatedUsers, 'from', () => ({ data: { id: 1, email: 'test@juice-sh.op' } }))
    mock.method(QuantityModel, 'findOne', async () => ({ quantity: 10 }))
    mock.method(QuantityModel, 'update', async () => [1])
    req.body.UserId = 1
    req.body.orderDetails = { paymentId: 'wallet' }
    mock.method(WalletModel, 'update', async () => [0])
    const quantityUpdate = mock.method(QuantityModel, 'update', async () => [1])

    const p = new Promise((resolve) => {
      next = (err: any) => { resolve(err) }
    })

    placeOrder()(req, res, next)
    const err = await p as Error

    assert.match(err.message, /Insufficient wallet balance/)
    assert.equal(quantityUpdate.mock.callCount(), 0)
  })
})
