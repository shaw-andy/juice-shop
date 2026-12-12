/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import * as metricsRoute from '../../routes/metrics'

let app: Express

const SUCCESS_METRIC = 'file_uploads_count'
const ERROR_METRIC = 'file_upload_errors'

before(async () => {
  const result = await createTestApp()
  app = result.app
  // createTestApp clears the Prometheus registry. Put the upload counters back
  // so the middleware and GET /metrics observe the same series.
  metricsRoute.reRegisterMetrics()
}, { timeout: 60000 })

void describe('file upload metric label cardinality', { concurrency: 1 }, () => {
  void it('POST /file-upload does not keep a success series per attacker content type', async () => {
    const contentTypes = distinctContentTypes('success')
    await assertContentTypesStayBounded(contentTypes, async (contentType) => {
      const res = await request(app)
        .post('/file-upload')
        .attach('file', Buffer.from('%PDF-1.1\n'), { filename: 'complaint.pdf', contentType })
      assert.equal(res.status, 204)
    })
  })

  void it('POST /file-upload does not keep an error series per attacker content type', async () => {
    const contentTypes = distinctContentTypes('error')
    await assertContentTypesStayBounded(contentTypes, async (contentType) => {
      const res = await request(app)
        .post('/file-upload')
        .attach('file', Buffer.from('<?xml version="1.0"?><root/>'), { filename: 'complaint.xml', contentType })
      assert.equal(res.status, 410)
    })
  })

  void it('POST /profile/image/file does not keep a series per attacker content type', async () => {
    const contentTypes = distinctContentTypes('profile')
    await assertContentTypesStayBounded(contentTypes, async (contentType) => {
      const res = await request(app)
        .post('/profile/image/file')
        .attach('file', Buffer.from('not-an-image'), { filename: 'avatar.bin', contentType })
      assert.ok(res.status >= 400)
    })
  })
})

function distinctContentTypes (prefix: string): string[] {
  return [1, 2, 3, 4].map((n) => `application/x-${prefix}-label-${n}`)
}

async function assertContentTypesStayBounded (contentTypes: string[], upload: (contentType: string) => Promise<void>) {
  const before = await scrapeFileTypes()
  for (const contentType of contentTypes) {
    await upload(contentType)
  }
  const after = await scrapeFileTypes()

  for (const contentType of contentTypes) {
    assert.equal(
      after.success.has(contentType) || after.errors.has(contentType),
      false,
      `content type ${contentType} was stored as a file_type label`
    )
  }

  assert.ok(
    added(before.success, after.success).length <= 1,
    `file_uploads_count gained ${added(before.success, after.success).length} file_type series from ${contentTypes.length} distinct content types`
  )
  assert.ok(
    added(before.errors, after.errors).length <= 1,
    `file_upload_errors gained ${added(before.errors, after.errors).length} file_type series from ${contentTypes.length} distinct content types`
  )
}

function added (before: Set<string>, after: Set<string>): string[] {
  return [...after].filter((value) => !before.has(value))
}

async function scrapeFileTypes (): Promise<{ success: Set<string>, errors: Set<string> }> {
  const res = await request(app).get('/metrics')
  assert.equal(res.status, 200)
  return {
    success: fileTypes(res.text, SUCCESS_METRIC),
    errors: fileTypes(res.text, ERROR_METRIC)
  }
}

function fileTypes (metricsText: string, metricName: string): Set<string> {
  const values = new Set<string>()
  const series = new RegExp(`^${metricName}\\{([^\\n}]*)\\}`, 'gm')
  for (const match of metricsText.matchAll(series)) {
    const fileType = /(?:^|,)file_type="((?:\\.|[^"\\])*)"/.exec(match[1])
    if (fileType != null) values.add(unescapeLabel(fileType[1]))
  }
  return values
}

function unescapeLabel (value: string): string {
  return value.replace(/\\(.)/g, '$1')
}
