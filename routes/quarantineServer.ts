/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import path from 'node:path'
import { type Request, type Response, type NextFunction } from 'express'
import { unsafeFileNameReason } from '../lib/utils'

export function serveQuarantineFiles () {
  return ({ params, query }: Request, res: Response, next: NextFunction) => {
    const file = params.file
    const error = unsafeFileNameReason(file)

    if (error === undefined) {
      res.sendFile(file, { root: path.resolve('ftp/quarantine/') })
    } else {
      res.status(403)
      next(new Error(error))
    }
  }
}
