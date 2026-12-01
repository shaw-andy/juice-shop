/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import request from 'supertest'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import { ChallengeModel } from '../../models/challenge'

const FixesDir = 'data/static/codefixes'
const NoFixes = { error: 'No fixes found for the snippet!' }
const AcceptedName = /^(?<challenge>.+)_(?<number>\d+)_correct\.[^.]+$/

interface AcceptedFix {
  challenge: string
  number: number
  file: string
  source: string
}

let app: Express

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

function acceptedFixes (): AcceptedFix[] {
  return fs.readdirSync(FixesDir).flatMap((file) => {
    const match = AcceptedName.exec(file)
    if (match?.groups == null) {
      return []
    }
    return [{
      challenge: match.groups.challenge,
      number: Number(match.groups.number),
      file,
      source: fs.readFileSync(`${FixesDir}/${file}`, 'utf8')
    }]
  })
}

function fixFiles (): string[] {
  return fs.readdirSync(FixesDir).sort()
}

async function challengeStatuses (): Promise<Array<{ key: string, codingChallengeStatus: number }>> {
  const rows = await ChallengeModel.findAll({
    attributes: ['key', 'codingChallengeStatus'],
    order: [['key', 'ASC']],
    raw: true
  })
  return rows.map((row) => ({
    key: String(row.key),
    codingChallengeStatus: Number(row.codingChallengeStatus)
  }))
}

function leaksAcceptedSource (body: { fixes?: unknown }, source: string): boolean {
  return Array.isArray(body.fixes) && body.fixes.some((fix) => fix === source)
}

void describe('coding challenge fix filename prefix', () => {
  void it('does not disclose an accepted patch to an anonymous prefix lookup', async () => {
    const accepted = acceptedFixes()
    const bender = accepted.find((sample) => sample.file === 'resetPasswordBenderChallenge_2_correct.yml')
    assert.ok(bender, 'expected the Bender accepted fix to be on disk')

    const listed = await request(app).get('/api/Challenges')
    assert.equal(listed.status, 200)
    const publicKeys = listed.body.data.map((challenge: { key: string }) => challenge.key)
    assert.equal(publicKeys.includes(bender.challenge), true)

    const filesBefore = fixFiles()
    const statusesBefore = await challengeStatuses()
    const probe = `${bender.challenge}_${bender.number}`
    const res = await request(app).get(`/snippets/fixes/${probe}`)
    assert.equal(leaksAcceptedSource(res.body, bender.source), false, `GET /snippets/fixes/${probe} returned ${bender.file}`)
    assert.equal(res.status, 404, `GET /snippets/fixes/${probe} -> ${res.status}`)
    assert.deepEqual(res.body, NoFixes)
    assert.deepEqual(fixFiles(), filesBefore)
    assert.deepEqual(await challengeStatuses(), statusesBefore)
  })

  void it('does not disclose an accepted patch when the underscore is percent-encoded', async () => {
    const source = fs.readFileSync(`${FixesDir}/resetPasswordBenderChallenge_2_correct.yml`, 'utf8')
    const res = await request(app).get('/snippets/fixes/resetPasswordBenderChallenge%5F2')
    assert.equal(leaksAcceptedSource(res.body, source), false, 'percent-encoded prefix returned the accepted Bender patch')
    assert.equal(res.status, 404)
    assert.deepEqual(res.body, NoFixes)
  })

  void it('does not disclose any accepted patch for candidate numbers 1 through 4', async () => {
    const accepted = acceptedFixes()
    assert.ok(accepted.length > 0)

    const listed = await request(app).get('/api/Challenges')
    const publicKeys = new Set(listed.body.data.map((challenge: { key: string }) => challenge.key))
    const filesBefore = fixFiles()
    const statusesBefore = await challengeStatuses()

    for (const sample of accepted) {
      assert.equal(publicKeys.has(sample.challenge), true, `${sample.challenge} is not in the public challenge list`)
      for (let number = 1; number <= 4; number++) {
        const probe = `${sample.challenge}_${number}`
        const res = await request(app).get(`/snippets/fixes/${probe}`)
        assert.equal(leaksAcceptedSource(res.body, sample.source), false, `GET /snippets/fixes/${probe} returned ${sample.file}`)
        assert.equal(res.status, 404, `GET /snippets/fixes/${probe} -> ${res.status}`)
        assert.deepEqual(res.body, NoFixes)
      }
    }

    assert.deepEqual(fixFiles(), filesBefore)
    assert.deepEqual(await challengeStatuses(), statusesBefore)
  })

  void it('does not treat a prefix key as a solved fix on POST', async () => {
    const accepted = acceptedFixes()
    assert.ok(accepted.length > 0)
    const filesBefore = fixFiles()
    const statusesBefore = await challengeStatuses()

    for (const sample of accepted) {
      for (let selectedFix = 0; selectedFix <= 3; selectedFix++) {
        const probe = `${sample.challenge}_${sample.number}`
        const res = await request(app)
          .post('/snippets/fixes')
          .send({ key: probe, selectedFix })
        assert.notEqual(res.body?.verdict, true, `POST /snippets/fixes key ${probe} selectedFix ${selectedFix} was accepted`)
        assert.equal(leaksAcceptedSource(res.body, sample.source), false, `POST /snippets/fixes key ${probe} returned ${sample.file}`)
        assert.equal(res.status, 404, `POST /snippets/fixes key ${probe} selectedFix ${selectedFix} -> ${res.status}`)
        assert.deepEqual(res.body, NoFixes)
      }
    }

    assert.deepEqual(fixFiles(), filesBefore)
    assert.deepEqual(await challengeStatuses(), statusesBefore)
  })
})
