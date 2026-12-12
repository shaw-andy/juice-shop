/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response } from 'express'
import jws from 'jws'
import { RecycleModel } from '../models/recycle'

import * as security from '../lib/insecurity'
import * as utils from '../lib/utils'

const callerIdFrom = (req: Request) => {
  const token = utils.jwtFrom(req)
  if (!token) return undefined
  let decoded
  try {
    decoded = jws.decode(token, { json: true })
  } catch {
    return undefined
  }
  // Only RS256 tokens count here; unsigned and HMAC tokens are rejected
  if (decoded?.header?.alg !== 'RS256' || !security.verify(token)) return undefined
  const userId = security.authenticatedUsers.get(token)?.data?.id
  return typeof userId === 'number' ? userId : undefined
}

export const getRecycleItem = () => (req: Request, res: Response) => {
  const userId = callerIdFrom(req)
  if (userId === undefined) {
    return res.status(401).json({ status: 'error', message: 'Unauthorized' })
  }
  if (!/^\d+$/.test(req.params.id)) {
    return res.status(400).json({ status: 'error', message: 'Invalid recycle id' })
  }
  RecycleModel.findAll({
    where: {
      id: parseInt(req.params.id, 10),
      UserId: userId
    }
  }).then((Recycle) => {
    return res.send(utils.queryResultToJson(Recycle))
  }).catch((_: unknown) => {
    return res.send('Error fetching recycled items. Please try again')
  })
}

export const blockRecycleItems = () => (req: Request, res: Response) => {
  const errMsg = { err: 'Sorry, this endpoint is not supported.' }
  return res.send(utils.queryResultToJson(errMsg))
}
