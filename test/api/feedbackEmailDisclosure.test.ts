/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import { UserModel } from '../../models/user'

let app: Express

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

/**
 * Login addresses are compared as stored on the user row. A public comment
 * must not contain the characters the startup mask keeps (everything after
 * the first three). The marker is taken from the database at runtime so the
 * test source does not embed account addresses.
 */
function disclosedAddressTail (email: string): string | undefined {
  const at = email.indexOf('@')
  if (at <= 3) return undefined
  return email.slice(3)
}

void describe('public feedback login-address disclosure', () => {
  void it('GET /api/Feedbacks without credentials does not reveal privileged login-address tails', async () => {
    const res = await request(app).get('/api/Feedbacks')
    assert.equal(res.status, 200)
    assert.ok(Array.isArray(res.body.data))
    const comments = res.body.data.map((row: { comment?: string }) => String(row?.comment ?? ''))
    assert.ok(comments.length > 0)

    const users = await UserModel.findAll({ attributes: ['email', 'role'] })
    const privileged = users.filter((user) => user.role === 'admin' || user.role === 'deluxe')
    assert.ok(privileged.some((user) => user.role === 'admin'))
    assert.ok(privileged.some((user) => user.role === 'deluxe'))

    const leakedRoles = new Set<string>()
    for (const user of users) {
      const email = user.email
      if (email == null) continue
      const tail = disclosedAddressTail(email)
      if (tail == null) continue
      const maskedTail = `***${tail}`
      if (comments.some((comment: string) => comment.includes(maskedTail))) {
        leakedRoles.add(user.role)
      }
    }

    assert.deepEqual(
      {
        admin: leakedRoles.has('admin'),
        deluxe: leakedRoles.has('deluxe'),
        any: leakedRoles.size > 0
      },
      { admin: false, deluxe: false, any: false }
    )
  })

  void it('GET /api/Feedbacks/ used by the About page does not reveal privileged login-address tails', async () => {
    const res = await request(app).get('/api/Feedbacks/')
    assert.equal(res.status, 200)
    assert.ok(Array.isArray(res.body.data))
    const comments = res.body.data.map((row: { comment?: string }) => String(row?.comment ?? ''))

    const users = await UserModel.findAll({ attributes: ['email', 'role'] })
    let leaked = 0
    for (const user of users) {
      if (user.role !== 'admin' && user.role !== 'deluxe') continue
      const email = user.email
      if (email == null) continue
      const tail = disclosedAddressTail(email)
      if (tail == null) continue
      const maskedTail = `***${tail}`
      if (comments.some((comment: string) => comment.includes(maskedTail))) leaked++
    }
    assert.equal(leaked, 0)
  })
})
