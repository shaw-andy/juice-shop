/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import path from 'node:path'
import express, { type Request, type Response, type NextFunction } from 'express'

const rasterImageTypes: Record<string, string> = {
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.png': 'image/png',
  '.gif': 'image/gif'
}
const shippedSvgImages = ['default.svg']

function setUploadedImageHeaders (res: Response, filePath: string) {
  res.setHeader('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'; sandbox")
  const name = path.basename(filePath)
  if (shippedSvgImages.includes(name)) return
  const type = rasterImageTypes[path.extname(name).toLowerCase()]
  if (type !== undefined) {
    res.setHeader('Content-Type', type)
  } else {
    res.setHeader('Content-Type', 'text/plain; charset=utf-8')
  }
}

// Mirrors how express.static maps a request path to a file, so every URL spelling that reaches the uploads directory is caught here first
export function serveUploadedImages (staticRoot = path.resolve('frontend/dist/frontend'), uploadsDir = path.join(staticRoot, 'assets/public/images/uploads')) {
  const serveUploads = express.static(uploadsDir, { setHeaders: setUploadedImageHeaders, index: false })
  return (req: Request, res: Response, next: NextFunction) => {
    if (req.method !== 'GET' && req.method !== 'HEAD') return next()
    let decodedPath: string
    try {
      decodedPath = decodeURIComponent(req.path)
    } catch {
      return next()
    }
    const resolved = path.join(staticRoot, path.normalize('.' + path.sep + decodedPath))
    if (!resolved.toLowerCase().startsWith((uploadsDir + path.sep).toLowerCase())) return next()

    const relativePath = resolved.slice(uploadsDir.length + 1).split(path.sep).map(encodeURIComponent).join('/')
    const originalUrl = req.url
    req.url = '/' + relativePath
    serveUploads(req, res, (err?: any) => {
      req.url = originalUrl
      if (err) {
        next(err)
        return
      }
      res.sendStatus(404)
    })
  }
}
