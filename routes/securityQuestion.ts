/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'
import { SecurityAnswerModel } from '../models/securityAnswer'
import { SecurityQuestionModel } from '../models/securityQuestion'
import * as security from '../lib/insecurity'

export function securityQuestion () {
  return async (req: Request, res: Response, next: NextFunction) => {
    const userId = security.verifiedUserIdFrom(req)
    if (userId === undefined) {
      res.json({})
      return
    }
    try {
      const answer = await SecurityAnswerModel.findOne({ where: { UserId: userId } })
      if (answer != null) {
        const question = await SecurityQuestionModel.findByPk(answer.SecurityQuestionId)
        res.json({ question })
      } else {
        res.json({})
      }
    } catch (error) {
      next(error)
    }
  }
}
