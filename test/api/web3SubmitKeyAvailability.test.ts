/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before, after } from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'
import { spawn } from 'node:child_process'
import { access, mkdir, writeFile } from 'node:fs/promises'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import type { AddressInfo } from 'node:net'
import type { Server } from 'node:http'

const clientFlag = 'SUBMIT_KEY_AVAILABILITY_CLIENT'
const burstSize = 40
const samples = 3
// A placeholder submitted key. It is not a credential from this repository.
const placeholderKey = '0x' + '11'.repeat(32)

interface Sample {
  status: number
  ms: number
  products: number
}

interface Overlap {
  sample: Sample
  statuses: number[]
}

interface ClientReport {
  baseline: number[]
  empty: Overlap[]
  keyed: Overlap[]
  benign: Overlap[]
}

if (process.env[clientFlag] === '1') {
  runClient(process.env.CLIENT_BASE ?? '').then((report) => {
    process.stdout.write(JSON.stringify(report) + '\n')
    process.exit(0)
  }, (error: unknown) => {
    console.error(error)
    process.exit(1)
  })
} else {
  process.env.NODE_ENV ??= 'test'

  let server: Server

  void describe('NFT key check availability', () => {
    before(async () => {
      await ensureStartupFiles()
      const { createTestApp } = await import('./helpers/setup')
      const result = await createTestApp()
      server = http.createServer(result.app)
      await new Promise<void>((resolve) => {
        server.listen(0, '127.0.0.1', () => { resolve() })
      })
    }, { timeout: 60000 })

    after(async () => {
      if (server == null) return
      await new Promise<void>((resolve, reject) => {
        server.close((error) => {
          if (error == null) resolve()
          else reject(error)
        })
      })
    })

    void it('does not stall catalog reads while unauthenticated key checks run', async () => {
      const address = server.address() as AddressInfo
      const report = await measureFromSeparateClient(`http://127.0.0.1:${address.port}`)

      for (const run of [...report.empty, ...report.keyed]) {
        assert.ok(run.statuses.length > 0)
        assert.ok(run.statuses.every((status) => status !== 404 && status < 500))
        assert.equal(run.sample.status, 200)
        assert.ok(run.sample.products > 0)
      }

      const benignMs = median(report.benign.map((run) => run.sample.ms))
      const emptyDelta = median(report.empty.map((run) => run.sample.ms)) - benignMs
      const keyedDelta = median(report.keyed.map((run) => run.sample.ms)) - benignMs
      // Extra wait beyond an equal burst of non-deriving requests. Grows with
      // repeated synchronous derivation and stays near zero once that work is
      // no longer done on each request.
      const allowance = Math.max(80, benignMs * 0.2)

      const failures: string[] = []
      if (emptyDelta >= allowance) {
        failures.push(`empty key checks added ${emptyDelta.toFixed(0)}ms to a catalog read (allowance ${allowance.toFixed(0)}ms, benign ${benignMs.toFixed(0)}ms)`)
      }
      if (keyedDelta >= allowance) {
        failures.push(`placeholder key checks added ${keyedDelta.toFixed(0)}ms to a catalog read (allowance ${allowance.toFixed(0)}ms, benign ${benignMs.toFixed(0)}ms)`)
      }
      assert.deepEqual(failures, [])
    }, { timeout: 120000 })
  })
}

function median (values: number[]): number {
  const sorted = [...values].sort((a, b) => a - b)
  return sorted[Math.floor(sorted.length / 2)]
}

async function ensureStartupFiles (): Promise<void> {
  const required = [
    'build/server.js',
    'frontend/dist/frontend/index.html',
    'frontend/dist/frontend/styles.css',
    'frontend/dist/frontend/main.js',
    'frontend/dist/frontend/polyfills.js',
    'frontend/dist/frontend/hacking-instructor-stub.js'
  ]
  for (const relative of required) {
    try {
      await access(relative)
    } catch {
      await mkdir(path.dirname(relative), { recursive: true })
      await writeFile(relative, '')
    }
  }
}

function measureFromSeparateClient (base: string): Promise<ClientReport> {
  const testFile = fileURLToPath(import.meta.url)
  const child = spawn(process.execPath, ['--import', 'tsx', testFile], {
    cwd: path.resolve(path.dirname(testFile), '../..'),
    env: {
      ...process.env,
      [clientFlag]: '1',
      CLIENT_BASE: base,
      NODE_ENV: 'test'
    },
    stdio: ['ignore', 'pipe', 'pipe']
  })

  let stdout = ''
  let stderr = ''
  child.stdout?.on('data', (chunk: Buffer) => { stdout += chunk.toString() })
  child.stderr?.on('data', (chunk: Buffer) => { stderr += chunk.toString() })

  return new Promise((resolve, reject) => {
    child.on('close', (code) => {
      if (code !== 0) {
        reject(new Error(`availability client exited ${code}: ${stderr}`))
        return
      }
      const line = stdout.trim().split('\n').pop()
      if (line == null || line === '') {
        reject(new Error(`availability client produced no report: ${stderr}`))
        return
      }
      resolve(JSON.parse(line) as ClientReport)
    })
  })
}

async function runClient (base: string): Promise<ClientReport> {
  await request('/rest/web3/submitKey', '{}')

  const baseline: number[] = []
  for (let i = 0; i < 5; i++) {
    baseline.push((await catalog()).ms)
  }

  const benign: Overlap[] = []
  const empty: Overlap[] = []
  const keyed: Overlap[] = []
  for (let i = 0; i < samples; i++) {
    benign.push(await overlap('/rest/web3/nftUnlocked'))
    empty.push(await overlap('/rest/web3/submitKey', '{}'))
    keyed.push(await overlap('/rest/web3/submitKey', JSON.stringify({ privateKey: placeholderKey })))
  }
  return { baseline, benign, empty, keyed }

  async function request (urlPath: string, body?: string): Promise<number> {
    const response = await fetch(base + urlPath, body == null
      ? undefined
      : {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body
        })
    await response.arrayBuffer()
    return response.status
  }

  async function catalog (): Promise<Sample> {
    const started = performance.now()
    const response = await fetch(base + '/api/Products')
    const payload = await response.json() as { data?: unknown[] }
    return {
      status: response.status,
      ms: performance.now() - started,
      products: Array.isArray(payload.data) ? payload.data.length : 0
    }
  }

  async function overlap (urlPath: string, body?: string): Promise<Overlap> {
    let firstDone: () => void = () => {}
    const first = new Promise<void>((resolve) => { firstDone = resolve })
    const pending = Array.from({ length: burstSize }, async () => {
      const status = await request(urlPath, body)
      firstDone()
      return status
    })
    await Promise.race([
      first,
      new Promise<void>((resolve) => { setTimeout(resolve, 2000) })
    ])
    const sample = await catalog()
    const statuses = await Promise.all(pending)
    return { sample, statuses }
  }
}
