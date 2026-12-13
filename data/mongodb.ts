/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

// @ts-expect-error FIXME due to non-existing type definitions for MarsDB
import * as MarsDB from 'marsdb'

export const reviewsCollection = new MarsDB.Collection('posts')
// Kept apart from reviewsCollection so liker emails never leave the server with a review document
export const reviewLikesCollection = new MarsDB.Collection('reviewLikes')
export const ordersCollection = new MarsDB.Collection('orders')
