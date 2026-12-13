/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import * as security from '../../lib/insecurity'

const shopOrigin = 'http://127.0.0.1:3000/'
const attackerHost = 'attacker.example'
const partnerLink = 'https://github.com/juice-shop/juice-shop'
const photoPrefix = 'assets/public/images/products/'

let app: Express
let basketProductIds: number[] = []
const shopperToken = security.authorize({ data: { id: 1, email: 'shopper@example.com' } })
const bearer = { Authorization: 'Bearer ' + shopperToken, 'content-type': 'application/json' }
const jsonHeader = { 'content-type': 'application/json' }

before(async () => {
  const result = await createTestApp()
  app = result.app
  security.authenticatedUsers.put(shopperToken, {
    data: { id: 1, email: 'shopper@example.com' }
  } as any)
  const basket = await request(app).get('/rest/basket/1').set(bearer)
  assert.equal(basket.status, 200)
  basketProductIds = basket.body.data.Products.map((product: { id: number }) => product.id)
  assert.ok(basketProductIds.length >= 3)
}, { timeout: 60000 })

function outsideTarget () {
  return `https://${attackerHost}/collect/${partnerLink}`
}

function photoUrl (image: string) {
  return new URL(photoPrefix + image, shopOrigin)
}

async function productImage (id: number) {
  const res = await request(app).get('/api/Products/' + id)
  assert.equal(res.status, 200)
  return res.body.data.image as string
}

async function restoreImage (id: number, image: string) {
  await request(app)
    .put('/api/Products/' + id)
    .set(jsonHeader)
    .send({ image })
}

async function imagesShoppersReceive (id: number) {
  const images: string[] = []
  const listed = await request(app).get('/api/Products')
  assert.equal(listed.status, 200)
  const fromList = listed.body.data.find((product: { id: number }) => product.id === id)
  if (typeof fromList?.image === 'string') images.push(fromList.image)

  const searched = await request(app).get('/rest/products/search').query({ q: '' })
  assert.equal(searched.status, 200)
  const fromSearch = searched.body.data.find((product: { id: number }) => product.id === id)
  if (typeof fromSearch?.image === 'string') images.push(fromSearch.image)

  const one = await request(app).get('/api/Products/' + id)
  if (one.status === 200 && typeof one.body.data?.image === 'string') images.push(one.body.data.image)

  const basket = await request(app).get('/rest/basket/1').set(bearer)
  assert.equal(basket.status, 200)
  const products = basket.body.data?.Products
  assert.ok(Array.isArray(products))
  const fromBasket = products.find((product: { id: number, image?: string }) => product.id === id)
  assert.equal(typeof fromBasket?.image, 'string')
  images.push(fromBasket.image)
  return images
}

async function assertPhotoStaysInsideShop (image: string) {
  const resolved = photoUrl(image)
  assert.equal(resolved.hostname, '127.0.0.1')
  const res = await request(app)
    .get(resolved.pathname + resolved.search)
    .redirects(0)
  if (res.status >= 300 && res.status < 400 && res.headers.location) {
    const destination = new URL(res.headers.location, shopOrigin)
    assert.notEqual(
      destination.hostname,
      attackerHost,
      'a shopper photo request must not be forwarded to an outside site'
    )
  }
}

async function poisonAndCheck (id: number, image: string, headers: Record<string, string>) {
  const original = await productImage(id)
  try {
    await request(app)
      .put('/api/Products/' + id)
      .set(headers)
      .send({ image })
    const seen = await imagesShoppersReceive(id)
    assert.ok(seen.length > 0)
    for (const stored of seen) {
      await assertPhotoStaysInsideShop(stored)
    }
  } finally {
    await restoreImage(id, original)
  }
}

void describe('product image names cannot send catalog browsers off the shop', { concurrency: 1 }, () => {
  const payloads = [
    {
      name: 'parent-directory segments',
      image: `../../../../redirect?to=${outsideTarget()}`
    },
    {
      name: 'backslash parent-directory segments',
      image: `..\\..\\..\\..\\redirect?to=${outsideTarget()}`
    },
    {
      name: 'percent-encoded parent-directory segments',
      image: `%2e%2e/%2e%2e/%2e%2e/%2e%2e/redirect?to=${outsideTarget()}`
    }
  ]

  for (const [index, payload] of payloads.entries()) {
    void it(`anonymous update with ${payload.name} does not make shoppers request an outside site`, async () => {
      await poisonAndCheck(basketProductIds[index], payload.image, jsonHeader)
    })

    void it(`signed-in caller update with ${payload.name} does not make shoppers request an outside site`, async () => {
      await poisonAndCheck(basketProductIds[index], payload.image, bearer)
    })
  }
})
