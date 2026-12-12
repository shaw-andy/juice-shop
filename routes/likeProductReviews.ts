/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'

import * as security from '../lib/insecurity'
import * as db from '../data/mongodb'

// MarsDB applies an update as an asynchronous find followed by a write, so two
// conditional updates on the same review can both match unless they are serialized.
const pendingLikes = new Map<string, Promise<unknown>>()

async function serializedForReview<T> (id: string, task: () => Promise<T>): Promise<T> {
  const previous = pendingLikes.get(id) ?? Promise.resolve()
  const current = previous.then(task)
  const settled = current.catch(() => {})
  pendingLikes.set(id, settled)
  void settled.then(() => {
    if (pendingLikes.get(id) === settled) pendingLikes.delete(id)
  })
  return await current
}

export function likeProductReviews () {
  return async (req: Request, res: Response, next: NextFunction) => {
    const id = req.body.id
    const user = security.authenticatedUsers.from(req)
    if (!user) {
      return res.status(401).json({ error: 'Unauthorized' })
    }
    if (typeof id !== 'string') {
      return res.status(400).json({ error: 'Wrong Params' })
    }
    const email = user.data.email

    try {
      const result = await serializedForReview(id, async () => await db.reviewsCollection.update(
        { _id: id, likedBy: { $ne: email } },
        { $inc: { likesCount: 1 }, $push: { likedBy: email } }
      ))
      if (result.modified === 0) {
        const exists = await db.reviewsCollection.count({ _id: id })
        return exists ? res.status(403).json({ error: 'Not allowed' }) : res.status(404).json({ error: 'Not found' })
      }
      res.json(result)
    } catch (err) {
      res.status(400).json({ error: 'Wrong Params' })
    }
  }
}
