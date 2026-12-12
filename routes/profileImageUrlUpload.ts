/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs/promises'
import https from 'node:https'
import dns from 'node:dns'
import net from 'node:net'
import { type LookupFunction } from 'node:net'
import { type Request, type Response, type NextFunction } from 'express'

import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'
import * as utils from '../lib/utils'
import logger from '../lib/logger'

const imageTypes: Record<string, string[]> = {
  'image/jpeg': ['jpg', 'jpeg'],
  'image/png': ['png'],
  'image/gif': ['gif'],
  'image/svg+xml': ['svg']
}
const maxImageBytes = 200000
const requestTimeoutMs = 10000

// Kept in separate lists because a BlockList also matches IPv4 addresses against IPv6 rules such as ::ffff:0:0/96
const blockedIPv4 = new net.BlockList()
for (const [network, prefix] of [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16],
  ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24], ['192.88.99.0', 24], ['192.168.0.0', 16],
  ['198.18.0.0', 15], ['198.51.100.0', 24], ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4]
] as const) blockedIPv4.addSubnet(network, prefix, 'ipv4')
const blockedIPv6 = new net.BlockList()
for (const [network, prefix] of [
  ['::', 128], ['::1', 128], ['::ffff:0:0', 96], ['64:ff9b::', 96], ['64:ff9b:1::', 48], ['100::', 64],
  ['2001::', 23], ['2001:db8::', 32], ['2002::', 16], ['fc00::', 7], ['fe80::', 10], ['fec0::', 10], ['ff00::', 8]
] as const) blockedIPv6.addSubnet(network, prefix, 'ipv6')

function isPublicAddress (address: string) {
  const family = net.isIP(address)
  if (family === 4) return !blockedIPv4.check(address, 'ipv4')
  if (family === 6) return !blockedIPv6.check(address, 'ipv6')
  return false
}

const publicOnlyLookup: LookupFunction = (hostname, options, callback) => {
  dns.lookup(hostname, { family: options.family, hints: options.hints, all: true }, (err, addresses) => {
    if (err) { callback(err, '', 0); return }
    const blocked = addresses.find(({ address }) => !isPublicAddress(address))
    if (addresses.length === 0 || blocked) {
      callback(new Error(`${hostname} does not resolve to a public address`), '', 0)
      return
    }
    if (options.all) {
      (callback as unknown as (err: null, addresses: dns.LookupAddress[]) => void)(null, addresses)
    } else {
      callback(null, addresses[0].address, addresses[0].family)
    }
  })
}

async function downloadPublicImage (imageUrl: string): Promise<{ body: Buffer, contentType: string }> {
  const url = new URL(imageUrl)
  if (url.protocol !== 'https:') throw new Error('only https image URLs are allowed')
  const host = url.hostname.replace(/^\[(.*)\]$/, '$1')
  if (net.isIP(host) !== 0 && !isPublicAddress(host)) throw new Error(`${host} is not a public address`)

  return await new Promise((resolve, reject) => {
    const req = https.get(url, { lookup: publicOnlyLookup, timeout: requestTimeoutMs }, (res) => {
      const contentType = (res.headers['content-type'] ?? '').split(';')[0].trim().toLowerCase()
      if (res.statusCode !== 200) {
        res.resume()
        reject(new Error(`url returned status code ${res.statusCode}`))
        return
      }
      if (!(contentType in imageTypes)) {
        res.resume()
        reject(new Error(`url returned non-image content type ${contentType}`))
        return
      }
      const chunks: Buffer[] = []
      let size = 0
      res.on('data', (chunk: Buffer) => {
        size += chunk.length
        if (size > maxImageBytes) {
          req.destroy(new Error('image exceeds maximum size'))
          return
        }
        chunks.push(chunk)
      })
      res.on('end', () => {
        if (size === 0) reject(new Error('url returned an empty body'))
        else resolve({ body: Buffer.concat(chunks), contentType })
      })
      res.on('error', reject)
    })
    req.on('timeout', () => { req.destroy(new Error('image request timed out')) })
    req.on('error', reject)
  })
}

export function profileImageUrlUpload () {
  return async (req: Request, res: Response, next: NextFunction) => {
    if (req.body.imageUrl !== undefined) {
      const url = req.body.imageUrl
      if (url.match(/(.)*solve\/challenges\/server-side(.)*/) !== null) req.app.locals.abused_ssrf_bug = true
      const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
      if (loggedInUser) {
        try {
          const { body, contentType } = await downloadPublicImage(url)
          const urlExt = url.split('.').slice(-1)[0].toLowerCase()
          const ext = imageTypes[contentType].includes(urlExt) ? urlExt : imageTypes[contentType][0]
          await fs.writeFile(`frontend/dist/frontend/assets/public/images/uploads/${loggedInUser.data.id}.${ext}`, body)
          const user = await UserModel.findByPk(loggedInUser.data.id)
          await user?.update({ profileImage: `/assets/public/images/uploads/${loggedInUser.data.id}.${ext}` })
        } catch (error) {
          try {
            const user = await UserModel.findByPk(loggedInUser.data.id)
            await user?.update({ profileImage: url })
            logger.warn(`Error retrieving user profile image: ${utils.getErrorMessage(error)}; using image link directly`)
          } catch (error) {
            next(error)
            return
          }
        }
      } else {
        next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
        return
      }
    }
    res.location(process.env.BASE_PATH + '/profile')
    res.redirect(process.env.BASE_PATH + '/profile')
  }
}
