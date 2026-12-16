/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

// @ts-expect-error FIXME due to non-existing type definitions for MarsDB
import * as MarsDB from 'marsdb'
import { type Review } from './types'

export const reviewsCollection = new MarsDB.Collection('posts')
export const ordersCollection = new MarsDB.Collection('orders')

// MarsDB has no secondary indexes, so any query not keyed by _id evaluates every stored review
const reviewIdsByProduct = new Map<string, string[]>()

export function reviewProductKey (product: unknown): string {
  if (typeof product === 'string' && product.trim() !== '' && !Number.isNaN(Number(product))) {
    return String(Number(product))
  }
  return String(product)
}

function indexReview (doc: { _id: string, product?: unknown }) {
  const key = reviewProductKey(doc.product)
  const ids = reviewIdsByProduct.get(key)
  if (ids === undefined) {
    reviewIdsByProduct.set(key, [doc._id])
  } else {
    ids.push(doc._id)
  }
}

function unindexReview (doc: { _id: string, product?: unknown }) {
  const key = reviewProductKey(doc.product)
  const ids = reviewIdsByProduct.get(key)
  if (ids === undefined) return
  const remaining = ids.filter(id => id !== doc._id)
  if (remaining.length === 0) {
    reviewIdsByProduct.delete(key)
  } else {
    reviewIdsByProduct.set(key, remaining)
  }
}

reviewsCollection.on('insert', (doc: { _id: string, product?: unknown }) => { indexReview(doc) })
reviewsCollection.on('remove', (_: unknown, doc: { _id: string, product?: unknown }) => { unindexReview(doc) })
reviewsCollection.on('update', (doc: { _id: string, product?: unknown }, original: { _id: string, product?: unknown }) => {
  if (reviewProductKey(doc.product) !== reviewProductKey(original.product)) {
    unindexReview(original)
    indexReview(doc)
  }
})

export async function findReviewsByProduct (product: unknown, limit: number): Promise<Review[]> {
  if (typeof product === 'number' && Number.isNaN(product)) return []
  const ids = reviewIdsByProduct.get(reviewProductKey(product)) ?? []
  const page = ids.slice(Math.max(0, ids.length - limit))
  if (page.length === 0) return []
  return await reviewsCollection.find({ _id: { $in: page } })
}
