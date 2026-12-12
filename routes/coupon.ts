/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'
import { BasketModel } from '../models/basket'
import * as security from '../lib/insecurity'
import { sessionBasketId } from './basket'

export function applyCoupon () {
  return async (req: Request, res: Response, next: NextFunction) => {
    try {
      const bid = sessionBasketId(req)
      if (bid === undefined) {
        return res.status(403).json({ error: 'Not allowed' })
      }
      const { params } = req
      let coupon: string | undefined | null = params.coupon ? decodeURIComponent(params.coupon) : undefined
      const discount = security.discountFromCoupon(coupon)
      coupon = discount ? coupon : null

      const basket = await BasketModel.findByPk(bid)
      if (!basket) {
        next(new Error(`Basket with id=${bid} does not exist.`))
        return
      }

      await basket.update({ coupon: coupon?.toString() })
      if (discount) {
        return res.json({ discount })
      } else {
        return res.status(404).send('Invalid coupon.')
      }
    } catch (error) {
      next(error)
    }
  }
}
