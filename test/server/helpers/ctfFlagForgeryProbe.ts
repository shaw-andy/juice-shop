/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import crypto from 'node:crypto'
import fs from 'node:fs'
import http from 'node:http'
import type { AddressInfo } from 'node:net'
import { notifications, challenges } from '../../../data/datacache'
import { loadStaticChallengeData } from '../../../data/staticData'
import * as utils from '../../../lib/utils'
import * as challengeUtils from '../../../lib/challengeUtils'
import * as webhook from '../../../lib/webhook'
import { repeatNotification } from '../../../routes/repeatNotification'

const KEY_FILE = 'ctf.key'

function shippedKey (): string | undefined {
  try {
    return fs.readFileSync(KEY_FILE, 'utf8')
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code
    if (code === 'ENOENT') {
      return undefined
    }
    throw error
  }
}

// Same HMAC the shop uses in lib/utils.ts ctfFlag, and the same construction
// juice-shop-ctf-cli stores as the scoreboard flag (HMAC-SHA1, UTF-8, hex).
function scoreboardFlag (name: string, key: string): string {
  return crypto.createHmac('sha1', key).update(name).digest('hex')
}

async function webhookFlag (name: string): Promise<string> {
  let body = ''
  const server = http.createServer((req, res) => {
    req.setEncoding('utf8')
    req.on('data', (chunk: string) => {
      body += chunk
    })
    req.on('end', () => {
      res.statusCode = 200
      res.end('ok')
    })
  })
  await new Promise<void>((resolve) => { server.listen(0, '127.0.0.1', resolve) })
  const port = (server.address() as AddressInfo).port
  try {
    await webhook.notify({ key: 'probe', name }, 0, 0, 0, `http://127.0.0.1:${port}/`)
  } finally {
    await new Promise<void>((resolve) => { server.close(() => { resolve() }) })
  }
  const parsed = JSON.parse(body) as { ctfFlag?: string }
  if (typeof parsed.ctfFlag !== 'string') {
    throw new Error('webhook payload did not include a flag')
  }
  return parsed.ctfFlag
}

async function main (): Promise<void> {
  const mode = process.argv[2]
  if (mode === 'unset') {
    delete process.env.CTF_KEY
  } else if (mode === 'empty') {
    process.env.CTF_KEY = ''
  } else if (mode !== 'operator') {
    throw new Error('probe mode must be unset, empty, or operator')
  }

  const keyFromFile = shippedKey()
  const names = (await loadStaticChallengeData()).map((challenge) => challenge.name)
  if (names.length === 0) {
    throw new Error('public challenge list was empty')
  }
  const sampleName = names[0]
  const issued = names.map((name) => utils.ctfFlag(name))
  const acceptedByScoreboard = (keyFromFile == null)
    ? 0
    : names.filter((name, index) => issued[index] === scoreboardFlag(name, keyFromFile)).length

  const sample = {
    key: 'scoreBoardChallenge',
    name: sampleName,
    description: 'probe',
    solved: true
  }
  notifications.length = 0
  challengeUtils.sendNotification(sample as any, false)
  const notificationFlag = notifications.at(-1)?.flag
  if (typeof notificationFlag !== 'string') {
    throw new Error('solved-challenge notification did not include a flag')
  }

  challenges.scoreBoardChallenge = { ...sample } as any
  let repeatStatus = 0
  repeatNotification()(
    { query: { challenge: encodeURIComponent(sampleName) } } as any,
    { sendStatus: (code: number) => { repeatStatus = code } } as any
  )
  const repeatFlag = notifications.at(-1)?.flag
  if (repeatStatus !== 200 || typeof repeatFlag !== 'string') {
    throw new Error('repeat notification did not include a flag')
  }

  const hookedFlag = await webhookFlag(sampleName)
  const operatorKey = process.env.CTF_KEY ?? ''
  const operatorAccepted = mode === 'operator' && issued[0] === scoreboardFlag(sampleName, operatorKey)

  const result = {
    mode,
    shippedKeyPresent: keyFromFile != null,
    challengeCount: names.length,
    acceptedByScoreboard,
    notificationAccepted: keyFromFile != null && notificationFlag === scoreboardFlag(sampleName, keyFromFile),
    repeatNotificationAccepted: keyFromFile != null && repeatFlag === scoreboardFlag(sampleName, keyFromFile),
    webhookAccepted: keyFromFile != null && hookedFlag === scoreboardFlag(sampleName, keyFromFile),
    notificationMatchesIssued: notificationFlag === issued[0],
    repeatMatchesIssued: repeatFlag === issued[0],
    webhookMatchesIssued: hookedFlag === issued[0],
    operatorKeyAccepted: operatorAccepted,
    committedKeyAcceptedForOperator: mode === 'operator' && keyFromFile != null && issued[0] === scoreboardFlag(sampleName, keyFromFile)
  }
  process.stdout.write(JSON.stringify(result) + '\n')
}

main().catch((error: unknown) => {
  const message = error instanceof Error ? error.message : String(error)
  process.stderr.write(message + '\n')
  process.exit(1)
})
