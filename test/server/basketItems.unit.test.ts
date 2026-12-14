/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, beforeEach, afterEach, mock } from 'node:test'
import assert from 'node:assert/strict'

const { BasketItemModel } = require('../../models/basketitem')
const { QuantityModel } = require('../../models/quantity')
const { quantityCheckBeforeBasketItemAddition, quantityCheckBeforeBasketItemUpdate } = require('../../routes/basketItems')

void describe('basketItems', () => {
  const originalBasketItemFindOne = BasketItemModel.findOne
  const originalQuantityFindOne = QuantityModel.findOne
  let req: any, res: any, next: any

  beforeEach(() => {
    req = { headers: {}, params: {}, body: {} }
    res = {
      status: mock.fn(() => res),
      json: mock.fn(),
      __: mock.fn((message: string, params?: { quantity: string }) => message.replace('{{quantity}}', params?.quantity ?? ''))
    }
    next = mock.fn()
    QuantityModel.findOne = mock.fn(async () => ({ quantity: 10, limitPerUser: 5 }))
  })

  afterEach(() => {
    BasketItemModel.findOne = originalBasketItemFindOne
    QuantityModel.findOne = originalQuantityFindOne
  })

  void describe('quantityCheckBeforeBasketItemAddition', () => {
    void it('checks only the requested quantity for a product not yet in the basket', async () => {
      BasketItemModel.findOne = mock.fn(async () => null)
      req.body = { BasketId: 1, ProductId: 1, quantity: 5 }

      await quantityCheckBeforeBasketItemAddition()(req, res, next)

      assert.deepEqual(BasketItemModel.findOne.mock.calls[0].arguments[0], { where: { BasketId: 1, ProductId: 1 } })
      assert.equal(next.mock.calls.length, 1)
      assert.equal(next.mock.calls[0].arguments.length, 0)
    })

    void it('allows adding to an existing basket item while the combined quantity is within limits', async () => {
      BasketItemModel.findOne = mock.fn(async () => ({ quantity: 3 }))
      req.body = { BasketId: 1, ProductId: 1, quantity: 2 }

      await quantityCheckBeforeBasketItemAddition()(req, res, next)

      assert.equal(next.mock.calls.length, 1)
      assert.equal(res.status.mock.calls.length, 0)
    })

    void it('rejects adding to an existing basket item when the combined quantity exceeds the per-user limit', async () => {
      BasketItemModel.findOne = mock.fn(async () => ({ quantity: 4 }))
      req.body = { BasketId: 1, ProductId: 1, quantity: 2 }

      await quantityCheckBeforeBasketItemAddition()(req, res, next)

      assert.equal(next.mock.calls.length, 0)
      assert.equal(res.status.mock.calls[0].arguments[0], 400)
      assert.deepEqual(res.json.mock.calls[0].arguments[0], { error: 'You can order only up to 5 items of this product.' })
    })

    void it('rejects adding to an existing basket item when the combined quantity exceeds the stock', async () => {
      QuantityModel.findOne = mock.fn(async () => ({ quantity: 10, limitPerUser: null }))
      BasketItemModel.findOne = mock.fn(async () => ({ quantity: 8 }))
      req.body = { BasketId: 1, ProductId: 1, quantity: 3 }

      await quantityCheckBeforeBasketItemAddition()(req, res, next)

      assert.equal(next.mock.calls.length, 0)
      assert.equal(res.status.mock.calls[0].arguments[0], 400)
      assert.deepEqual(res.json.mock.calls[0].arguments[0], { error: 'We are out of stock! Sorry for the inconvenience.' })
    })

    void it('does not look up an existing basket item without a basket ID', async () => {
      BasketItemModel.findOne = mock.fn(async () => ({ quantity: 4 }))
      req.body = { ProductId: 1, quantity: 2 }

      await quantityCheckBeforeBasketItemAddition()(req, res, next)

      assert.equal(BasketItemModel.findOne.mock.calls.length, 0)
      assert.equal(next.mock.calls.length, 1)
    })
  })

  void describe('quantityCheckBeforeBasketItemUpdate', () => {
    void it('checks the new quantity as the total quantity of the basket item', async () => {
      BasketItemModel.findOne = mock.fn(async () => ({ ProductId: 1, quantity: 4 }))
      req.params.id = 42
      req.body = { quantity: 5 }

      await quantityCheckBeforeBasketItemUpdate()(req, res, next)

      assert.equal(next.mock.calls.length, 1)
      assert.equal(next.mock.calls[0].arguments.length, 0)
    })

    void it('passes errors from the quantity check on to the error handler', async () => {
      BasketItemModel.findOne = mock.fn(async () => ({ ProductId: 1, quantity: 1 }))
      QuantityModel.findOne = mock.fn(async () => null)
      req.params.id = 42
      req.body = { quantity: 2 }

      await quantityCheckBeforeBasketItemUpdate()(req, res, next)

      assert.equal(next.mock.calls.length, 1)
      assert.equal(next.mock.calls[0].arguments[0].message, 'No such product found!')
    })
  })
})
