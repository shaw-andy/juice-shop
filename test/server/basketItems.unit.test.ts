/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, beforeEach, afterEach, mock } from 'node:test'
import assert from 'node:assert/strict'
import { quantityCheckBeforeBasketItemAddition, quantityCheckBeforeBasketItemUpdate } from '../../routes/basketItems'
import { BasketItemModel } from '../../models/basketitem'
import { QuantityModel } from '../../models/quantity'
import * as security from '../../lib/insecurity'

void describe('basketItems', () => {
  let req: any
  let res: any
  let next: any

  beforeEach(() => {
    req = { body: {}, params: {}, headers: {}, cookies: {}, query: {} }
    res = { status: mock.fn(() => res), json: mock.fn(), __: mock.fn((message: string) => message) }
    next = mock.fn()
    mock.method(security.authenticatedUsers, 'from', () => undefined)
  })

  afterEach(() => {
    mock.restoreAll()
  })

  void describe('quantityCheckBeforeBasketItemAddition', () => {
    void it('should check combined quantity of existing basket item against per-user limit', async () => {
      req.body = { BasketId: 1, ProductId: 1, quantity: 2 }
      mock.method(BasketItemModel, 'findOne', async () => ({ quantity: 4 }))
      mock.method(QuantityModel, 'findOne', async () => ({ quantity: 100, limitPerUser: 5 }))

      await quantityCheckBeforeBasketItemAddition()(req, res, next)

      assert.equal(next.mock.calls.length, 0)
      assert.equal(res.status.mock.calls[0].arguments[0], 400)
    })

    void it('should check combined quantity of existing basket item against stock', async () => {
      req.body = { BasketId: 1, ProductId: 1, quantity: 2 }
      mock.method(BasketItemModel, 'findOne', async () => ({ quantity: 2 }))
      mock.method(QuantityModel, 'findOne', async () => ({ quantity: 3, limitPerUser: null }))

      await quantityCheckBeforeBasketItemAddition()(req, res, next)

      assert.equal(next.mock.calls.length, 0)
      assert.equal(res.status.mock.calls[0].arguments[0], 400)
      assert.deepEqual(res.json.mock.calls[0].arguments[0], { error: 'We are out of stock! Sorry for the inconvenience.' })
    })

    void it('should pass when combined quantity is within limits', async () => {
      req.body = { BasketId: 1, ProductId: 1, quantity: 1 }
      mock.method(BasketItemModel, 'findOne', async () => ({ quantity: 4 }))
      mock.method(QuantityModel, 'findOne', async () => ({ quantity: 100, limitPerUser: 5 }))

      await quantityCheckBeforeBasketItemAddition()(req, res, next)

      assert.equal(next.mock.calls.length, 1)
      assert.equal(next.mock.calls[0].arguments.length, 0)
    })
  })

  void describe('quantityCheckBeforeBasketItemUpdate', () => {
    void it('should call next with error if quantity check fails', async () => {
      req.params.id = 1
      req.body = { quantity: 2 }
      mock.method(BasketItemModel, 'findOne', async () => ({ ProductId: 999 }))
      mock.method(QuantityModel, 'findOne', async () => null)

      await quantityCheckBeforeBasketItemUpdate()(req, res, next)

      assert.equal(next.mock.calls.length, 1)
      assert.equal(next.mock.calls[0].arguments[0].message, 'No such product found!')
    })
  })
})
