/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'
import { BasketModel } from '../models/basket'
import * as security from '../lib/insecurity'

export function applyCoupon () {
  return async (req: Request, res: Response, next: NextFunction) => {
    try {
      const id = req.params.id
      const user = security.authenticatedUsers.from(req)
      if (!user?.data?.id) {
        return res.status(401).send('Unauthorized')
      }

      const coupon = req.params.coupon ? decodeURIComponent(req.params.coupon) : undefined
      const discount = security.discountFromCoupon(coupon)
      if (!discount) {
        return res.status(404).send('Invalid coupon.')
      }

      // Ownership is part of the UPDATE itself so the check and the write cannot diverge
      const [updated] = await BasketModel.update({ coupon }, { where: { id, UserId: user.data.id } })
      if (updated === 0) {
        next(new Error(`Basket with id=${id} does not exist.`))
        return
      }
      return res.json({ discount })
    } catch (error) {
      next(error)
    }
  }
}
