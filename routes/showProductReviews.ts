/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'

import * as challengeUtils from '../lib/challengeUtils'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'
import * as db from '../data/mongodb'
import * as utils from '../lib/utils'

interface StoredReview {
  _id: string
  product: number | string
  message: string
  author: string
  likesCount: number
}

// Blocking sleep function as in native MongoDB
// @ts-expect-error FIXME Type safety broken for global object
global.sleep = (time: number) => {
  // Ensure that users don't accidentally dos their servers for too long
  if (time > 2000) {
    time = 2000
  }
  const stop = new Date().getTime()
  while (new Date().getTime() < stop + time) {
    ;
  }
}

export function showProductReviews () {
  return async (req: Request, res: Response, next: NextFunction) => {
    // Truncate id to avoid unintentional RCE
    const id = !utils.isChallengeEnabled(challenges.noSqlCommandChallenge) ? Number(req.params.id) : utils.trunc(req.params.id, 40)

    // Measure how long the query takes, to check if there was a nosql dos attack
    const t0 = new Date().getTime()

    let reviews: StoredReview[]
    let likes: Array<{ reviewId: string }> = []
    const user = security.authenticatedUsers.from(req)
    try {
      reviews = await db.reviewsCollection.find({ $where: 'this.product == ' + id })
      const t1 = new Date().getTime()
      challengeUtils.solveIf(challenges.noSqlCommandChallenge, () => { return (t1 - t0) > 2000 })
      if (user !== undefined) {
        likes = await db.reviewLikesCollection.find({ email: user.data.email })
      }
    } catch {
      res.status(400).json({ error: 'Wrong Params' })
      return
    }
    const likedReviewIds = new Set(likes.map((like) => like.reviewId))
    res.json(utils.queryResultToJson(reviews.map((review) => ({
      _id: review._id,
      product: review.product,
      message: review.message,
      author: review.author,
      likesCount: review.likesCount,
      liked: user === undefined || likedReviewIds.has(review._id)
    }))))
  }
}
