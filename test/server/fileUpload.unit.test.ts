/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, beforeEach, after } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs/promises'
import path from 'node:path'
import { challenges } from '../../data/datacache'
import { type Challenge } from '@juice-shop/data/types'
import { checkUploadSize, checkFileType, handleZipFileUpload } from '../../routes/fileUpload'

void describe('fileUpload', () => {
  let req: any
  let res: any
  let save: any

  beforeEach(() => {
    req = { file: { originalname: '' } }
    res = {}
    save = () => ({
      then () { }
    })
  })

  void describe('should not solve "uploadSizeChallenge" when file size is', () => {
    const sizes = [0, 1, 100, 1000, 10000, 99999, 100000]
    sizes.forEach(size => {
      void it(`${size} bytes`, () => {
        challenges.uploadSizeChallenge = { solved: false, save } as unknown as Challenge
        req.file.size = size

        checkUploadSize(req, res, () => {})

        assert.equal(challenges.uploadSizeChallenge.solved, false)
      })
    })
  })

  void it('should solve "uploadSizeChallenge" when file size exceeds 100000 bytes', () => {
    challenges.uploadSizeChallenge = { solved: false, save } as unknown as Challenge
    req.file.size = 100001

    checkUploadSize(req, res, () => {})

    assert.equal(challenges.uploadSizeChallenge.solved, true)
  })

  void it('should solve "uploadTypeChallenge" when file type is not PDF', () => {
    challenges.uploadTypeChallenge = { solved: false, save } as unknown as Challenge
    req.file.originalname = 'hack.exe'

    checkFileType(req, res, () => {})

    assert.equal(challenges.uploadTypeChallenge.solved, true)
  })

  void it('should not solve "uploadTypeChallenge" when file type is PDF', () => {
    challenges.uploadTypeChallenge = { solved: false, save } as unknown as Challenge
    req.file.originalname = 'hack.pdf'

    checkFileType(req, res, () => {})

    assert.equal(challenges.uploadTypeChallenge.solved, false)
  })
})

const nestedDir = path.resolve('uploads/complaints/complaint-folder')

void describe('fileUpload zip extraction', () => {
  after(async () => {
    await fs.rm(nestedDir, { recursive: true, force: true })
  })

  void it('stores files from a zip that also contains a directory entry', async () => {
    const buffer = await fs.readFile(path.resolve('test/files/nestedComplaint.zip'))
    let statusCode = 0
    let ended = false
    const res = {
      status: (code: number) => {
        statusCode = code
        return res
      },
      end: () => {
        ended = true
      }
    }
    let nextArg: unknown
    const next = (err?: unknown) => {
      nextArg = err
    }

    await handleZipFileUpload({ file: { originalname: 'nestedComplaint.zip', buffer } } as any, res as any, next)

    assert.equal(nextArg, undefined)
    assert.equal(statusCode, 204)
    assert.equal(ended, true)
    assert.equal(await fs.readFile(path.join(nestedDir, 'invoice.txt'), 'utf8'), 'nested-ok\n')
  })
})
