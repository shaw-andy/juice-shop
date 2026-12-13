/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'
import { RecycleModel } from '../models/recycle'
import { AddressModel } from '../models/address'

import * as utils from '../lib/utils'

export const getRecycleItem = () => (req: Request, res: Response) => {
  RecycleModel.findAll({
    where: {
      id: JSON.parse(req.params.id)
    }
  }).then((Recycle) => {
    return res.send(utils.queryResultToJson(Recycle))
  }).catch((_: unknown) => {
    return res.send('Error fetching recycled items. Please try again')
  })
}

export const checkRecycleAddressOwnership = () => async (req: Request, res: Response, next: NextFunction) => {
  if (req.body.AddressId === undefined || req.body.AddressId === null) {
    next()
    return
  }
  const address = await AddressModel.findOne({ where: { id: req.body.AddressId, UserId: req.body.UserId } })
  if (address == null) {
    res.status(400).json({ status: 'error', data: 'Malicious activity detected.' })
    return
  }
  req.body.AddressId = address.id
  next()
}

export const blockRecycleItems = () => (req: Request, res: Response) => {
  const errMsg = { err: 'Sorry, this endpoint is not supported.' }
  return res.send(utils.queryResultToJson(errMsg))
}
