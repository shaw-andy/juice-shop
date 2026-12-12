/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { STATUS_CODES } from 'node:http'
import { type Request, type Response, type NextFunction } from 'express'
import config from 'config'
import logger from './logger'
import * as utils from './utils'

function escapeHtml (text: string) {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')
}

function statusOf (err: any, res: Response) {
  const status = Number(err?.status ?? err?.statusCode)
  if (Number.isInteger(status) && status >= 400 && status <= 599) {
    return status
  }
  return res.statusCode >= 400 ? res.statusCode : 500
}

// Messages of plain Errors raised by the shop itself are shown; library, database and system errors can embed SQL or file paths
function isClientSafe (err: any) {
  if (err?.expose === true) {
    return true
  }
  return err instanceof Error &&
    Object.getPrototypeOf(err) === Error.prototype &&
    !['sql', 'syscall', 'path', 'errno'].some(field => field in err)
}

export function errorHandler () {
  const title = `${config.get<string>('application.name')} (Express ${utils.version('express')})`

  return (err: any, req: Request, res: Response, next: NextFunction) => {
    if (process.env.NODE_ENV !== 'test') {
      logger.error(err instanceof Error ? (err.stack ?? err.message) : String(err))
    }
    if (res.headersSent) {
      next(err)
      return
    }

    const status = statusOf(err, res)
    const message = isClientSafe(err) && typeof err.message === 'string' ? err.message : (STATUS_CODES[status] ?? 'Error')

    res.status(status)
    res.setHeader('X-Content-Type-Options', 'nosniff')

    switch (req.accepts(['html', 'json', 'text'])) {
      case 'html':
        res.type('html').send(`<!DOCTYPE html><html><head><meta charset="utf-8"><title>Error: ${escapeHtml(message)}</title></head><body><h1>${escapeHtml(title)}</h1><h2><em>${status}</em> Error: ${escapeHtml(message)}</h2></body></html>`)
        break
      case 'json':
        res.json({ error: { message } })
        break
      default:
        res.type('text').send(`Error: ${message}`)
    }
  }
}
