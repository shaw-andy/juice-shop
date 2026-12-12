/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */
import { type Request, type Response, type NextFunction } from 'express'
import { UserModel } from '../models/user'
import { decode } from 'jsonwebtoken'
import * as security from '../lib/insecurity'

async function retrieveUserList (req: Request, res: Response, next: NextFunction) {
  try {
    const callerId = security.authenticatedUsers.from(req)?.data?.id
    if (callerId === undefined || callerId === null) {
      res.status(401).json({ status: 'error', message: 'Unauthorized' })
      return
    }
    const caller = await UserModel.findByPk(callerId)
    if (caller?.role !== security.roles.admin) {
      res.status(403).json({ status: 'error', message: 'Forbidden' })
      return
    }

    const users = await UserModel.findAll({
      attributes: { exclude: ['password', 'totpSecret', 'deluxeToken'] }
    })

    res.json({
      status: 'success',
      data: users.map((user) => {
        let lastLoginTime: number | null = null
        if (user.id === caller.id) {
          const userToken = security.authenticatedUsers.tokenOf(user)
          const parsedToken = userToken ? decode(userToken, { json: true }) : null
          lastLoginTime = parsedToken?.iat ?? null
        }

        return {
          ...user.dataValues,
          lastLoginTime
        }
      })
    })
  } catch (error) {
    next(error)
  }
}

export default () => retrieveUserList
