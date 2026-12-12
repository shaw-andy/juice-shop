/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response } from 'express'
import { ComplaintModel } from '../models/complaint'

export function getComplaints () {
  return async (req: Request, res: Response) => {
    // req.user is the payload express-jwt verified in security.isAuthorized()
    const userId = (req as Request & { user?: { data?: { id?: unknown } } }).user?.data?.id
    if (typeof userId !== 'number') {
      res.status(200).json({ status: 'success', data: [] })
      return
    }
    const complaints = await ComplaintModel.findAll({ where: { UserId: userId } })
    res.status(200).json({ status: 'success', data: complaints })
  }
}
