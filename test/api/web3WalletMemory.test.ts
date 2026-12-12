/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { once } from 'node:events'
import v8 from 'node:v8'
import vm from 'node:vm'
import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'

const MAX_PENDING_WALLET_ADDRESSES = 32
const SAMPLES = 40
const PAYLOAD_PAD = 4096

let app: Express
let customerToken: string

function collectGarbage (): void {
  v8.setFlagsFromString('--expose-gc')
  const gc = vm.runInNewContext('gc') as () => void
  gc()
  gc()
}

function marker (prefix: string, index: number): string {
  return prefix + String(index).padStart(4, '0')
}

function validAddress (tag: string, index: number): string {
  const body = ['f0', '0d'].join('') + index.toString(16).padStart(4, '0') + tag
  return '0x' + body + '0'.repeat(40 - body.length)
}

async function countMarkers (patternSources: string[]): Promise<number[]> {
  await new Promise<void>(resolve => { setImmediate(resolve) })
  collectGarbage()
  const patterns = patternSources.map((source) => new RegExp(source, 'g'))
  const found = patterns.map(() => new Set<string>())
  const stream = v8.getHeapSnapshot()
  let carry = ''
  stream.setEncoding('utf8')
  stream.on('data', (chunk: string) => {
    const text = carry + chunk
    for (let i = 0; i < patterns.length; i++) {
      const pattern = patterns[i]
      pattern.lastIndex = 0
      const matches = text.match(pattern)
      if (matches !== null) {
        for (const match of matches) found[i].add(match)
      }
    }
    carry = text.slice(-64)
  })
  await once(stream, 'end')
  return found.map((matches) => matches.size)
}

async function postJson (path: string, body: object, token?: string): Promise<number> {
  const req = request(app).post(path).set('Content-Type', 'application/json')
  if (token !== undefined) {
    req.set('Authorization', 'Bearer ' + token)
  }
  const res = await req.send(body)
  return res.status
}

async function postSamples (path: string, buildBody: (index: number) => object, token?: string): Promise<void> {
  for (let index = 0; index < SAMPLES; index++) {
    await postJson(path, buildBody(index), token)
  }
}

void describe('wallet exploit address retention', () => {
  before(async () => {
    const result = await createTestApp()
    app = result.app

    const email = 'wallet-memory-probe@example.test'
    const password = 'placeholder-password'
    const registered = await request(app)
      .post('/api/Users')
      .set('Content-Type', 'application/json')
      .send({ email, password, passwordRepeat: password })
    assert.equal(registered.status, 201)

    const loginRes = await request(app)
      .post('/rest/user/login')
      .set('Content-Type', 'application/json')
      .send({ email, password })
    assert.equal(loginRes.status, 200)
    customerToken = loginRes.body.authentication.token as string
  }, { timeout: 120000 })

  void it('does not retain request bodies that the wallet listener never stores', async () => {
    const pattern = 'ctlmem\\d{4}'
    assert.deepEqual(await countMarkers([pattern]), [0])
    await postSamples('/rest/unused-memory-probe', (index) => ({
      walletAddress: marker('ctlmem', index) + 'x'.repeat(PAYLOAD_PAD)
    }))
    assert.deepEqual(await countMarkers([pattern]), [0])
  }, { timeout: 120000 })

  void it('does not keep unbounded or non-address walletAddress values from anonymous requests', async () => {
    const patterns = ['invmem\\d{4}', 'objmem\\d{4}', 'f00d[0-9a-f]{4}a1']
    assert.deepEqual(await countMarkers(patterns), [0, 0, 0])

    await postSamples('/rest/web3/walletExploitAddress', (index) => ({
      walletAddress: marker('invmem', index) + 'x'.repeat(PAYLOAD_PAD)
    }))
    await postSamples('/rest/web3/walletExploitAddress', (index) => ({
      walletAddress: { tag: marker('objmem', index), pad: 'y'.repeat(1024) }
    }))
    await postSamples('/rest/web3/walletExploitAddress', (index) => ({
      walletAddress: validAddress('a1', index)
    }))

    const [invalidRetained, objectsRetained, addressesRetained] = await countMarkers(patterns)
    assert.equal(
      `${invalidRetained},${objectsRetained},${addressesRetained <= MAX_PENDING_WALLET_ADDRESSES}`,
      '0,0,true',
      `anonymous retained invalid=${invalidRetained} objects=${objectsRetained} addresses=${addressesRetained} cap=${MAX_PENDING_WALLET_ADDRESSES}`
    )
  }, { timeout: 180000 })

  void it('does not keep unbounded or non-address walletAddress values from a registered customer', async () => {
    const patterns = ['ainv\\d{4}', 'aobj\\d{4}', 'f00d[0-9a-f]{4}a2']
    assert.deepEqual(await countMarkers(patterns), [0, 0, 0])

    await postSamples('/rest/web3/walletExploitAddress', (index) => ({
      walletAddress: marker('ainv', index) + 'x'.repeat(PAYLOAD_PAD)
    }), customerToken)
    await postSamples('/rest/web3/walletExploitAddress', (index) => ({
      walletAddress: { tag: marker('aobj', index), pad: 'y'.repeat(1024) }
    }), customerToken)
    await postSamples('/rest/web3/walletExploitAddress', (index) => ({
      walletAddress: validAddress('a2', index)
    }), customerToken)

    const [invalidRetained, objectsRetained, addressesRetained] = await countMarkers(patterns)
    assert.equal(
      `${invalidRetained},${objectsRetained},${addressesRetained <= MAX_PENDING_WALLET_ADDRESSES}`,
      '0,0,true',
      `customer retained invalid=${invalidRetained} objects=${objectsRetained} addresses=${addressesRetained} cap=${MAX_PENDING_WALLET_ADDRESSES}`
    )
  }, { timeout: 180000 })
})
