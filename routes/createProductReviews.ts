/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'

import * as challengeUtils from '../lib/challengeUtils'
import { reviewsCollection } from '../data/mongodb'
import { challenges } from '../data/datacache'
import { ProductModel } from '../models/product'
import * as security from '../lib/insecurity'
import * as utils from '../lib/utils'

export const MAX_REVIEW_MESSAGE_LENGTH = 160
export const MAX_REVIEW_AUTHOR_LENGTH = 254
export const MAX_REVIEWS_PER_PRODUCT = 100

const productLocks = new Map<number, Promise<unknown>>()

// Serializes count-then-insert per product so concurrent requests cannot overshoot the cap
async function withProductLock<T> (productId: number, fn: () => Promise<T>): Promise<T> {
  const previous = productLocks.get(productId) ?? Promise.resolve()
  const run = previous.catch(() => {}).then(fn)
  productLocks.set(productId, run)
  try {
    return await run
  } finally {
    if (productLocks.get(productId) === run) productLocks.delete(productId)
  }
}

export function isValidReviewMessage (message: unknown): message is string {
  return typeof message === 'string' && message.length <= MAX_REVIEW_MESSAGE_LENGTH
}

export function checkReviewMessage () {
  return (req: Request, res: Response, next: NextFunction) => {
    if (!isValidReviewMessage(req.body?.message)) {
      res.status(400).json({ error: `Review message must be text of at most ${MAX_REVIEW_MESSAGE_LENGTH} characters.` })
      return
    }
    next()
  }
}

export function createProductReviews () {
  return async (req: Request, res: Response) => {
    const user = security.authenticatedUsers.from(req)
    const { message, author } = req.body ?? {}
    if (!isValidReviewMessage(message)) {
      return res.status(400).json({ error: `Review message must be text of at most ${MAX_REVIEW_MESSAGE_LENGTH} characters.` })
    }
    if (typeof author !== 'string' || author.length > MAX_REVIEW_AUTHOR_LENGTH) {
      return res.status(400).json({ error: `Review author must be text of at most ${MAX_REVIEW_AUTHOR_LENGTH} characters.` })
    }

    try {
      const requestedId = Number(req.params.id)
      const product = Number.isSafeInteger(requestedId) ? await ProductModel.findByPk(requestedId) : null
      if (product === null) {
        return res.status(404).json({ error: 'Product not found.' })
      }
      const productId = product.id

      const inserted = await withProductLock(productId, async () => {
        const existing: number = await reviewsCollection.count({ product: productId })
        if (existing >= MAX_REVIEWS_PER_PRODUCT) return false
        await reviewsCollection.insert({
          product: productId,
          message,
          author,
          likesCount: 0,
          likedBy: []
        })
        return true
      })
      if (!inserted) {
        return res.status(429).json({ error: 'This product has reached the maximum number of reviews.' })
      }

      challengeUtils.solveIf(
        challenges.forgedReviewChallenge,
        () => user?.data?.email !== author
      )
      return res.status(201).json({ status: 'success' })
    } catch (err: unknown) {
      return res.status(500).json(utils.getErrorMessage(err))
    }
  }
}
