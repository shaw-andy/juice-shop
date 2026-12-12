/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response } from 'express'

import { reviewsCollection } from '../data/mongodb'
import * as security from '../lib/insecurity'
import * as utils from '../lib/utils'

export function createProductReviews () {
  return async (req: Request, res: Response) => {
    const author = security.authenticatedUsers.from(req)?.data?.email
    if (!author) {
      return res.status(401).json({ status: 'error', message: 'Authentication required' })
    }
    if (req.body.author !== undefined && req.body.author !== author) {
      return res.status(403).json({ status: 'error', message: 'Reviews can only be posted as the signed-in user' })
    }

    try {
      await reviewsCollection.insert({
        product: req.params.id,
        message: req.body.message,
        author,
        likesCount: 0,
        likedBy: []
      })
      return res.status(201).json({ status: 'success' })
    } catch (err: unknown) {
      return res.status(500).json(utils.getErrorMessage(err))
    }
  }
}
