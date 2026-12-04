/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response } from 'express'
import { ValidationError } from 'sequelize'
import { RecycleModel } from '../models/recycle'
import { AddressModel } from '../models/address'

import * as utils from '../lib/utils'

export const createRecycleItem = () => async (req: Request, res: Response) => {
  const address = await AddressModel.findOne({ where: { id: req.body.AddressId, UserId: req.body.UserId } })
  if (address == null) {
    res.status(400).json({ status: 'error', data: 'Malicious activity detected.' })
    return
  }
  try {
    const recycle = await RecycleModel.create({
      UserId: address.UserId,
      AddressId: address.id,
      quantity: req.body.quantity,
      isPickup: req.body.isPickup,
      date: req.body.date
    })
    res.status(201).json({ status: 'success', data: recycle })
  } catch (error: unknown) {
    if (error instanceof ValidationError) {
      res.status(400).json({ status: 'error', data: error.message })
      return
    }
    throw error
  }
}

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

export const blockRecycleItems = () => (req: Request, res: Response) => {
  const errMsg = { err: 'Sorry, this endpoint is not supported.' }
  return res.send(utils.queryResultToJson(errMsg))
}
