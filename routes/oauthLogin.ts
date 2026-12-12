/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response } from 'express'
import config from 'config'
import crypto from 'node:crypto'

import { BasketModel } from '../models/basket'
import { UserModel } from '../models/user'
import * as security from '../lib/insecurity'

const googleTokenInfoUrl = 'https://oauth2.googleapis.com/tokeninfo'

interface GoogleTokenInfo {
  aud?: string
  email?: string
  email_verified?: string | boolean
}

async function verifiedGoogleEmail (accessToken: string): Promise<string | null> {
  const clientId = config.has('application.googleOauth.clientId') ? config.get<string>('application.googleOauth.clientId') : undefined
  if (!clientId) return null

  const response = await fetch(`${googleTokenInfoUrl}?access_token=${encodeURIComponent(accessToken)}`, { signal: AbortSignal.timeout(10000) })
  if (!response.ok) return null

  const tokenInfo = await response.json() as GoogleTokenInfo
  if (tokenInfo.aud !== clientId) return null
  if (String(tokenInfo.email_verified) !== 'true' || typeof tokenInfo.email !== 'string' || tokenInfo.email === '') return null
  return tokenInfo.email
}

export function oauthLogin () {
  return async (req: Request, res: Response) => {
    const accessToken = req.body?.accessToken
    const email = typeof accessToken === 'string' && accessToken !== '' ? await verifiedGoogleEmail(accessToken).catch(() => null) : null
    if (email === null) {
      res.status(401).json({ status: 'error', message: 'Google sign-in failed.' })
      return
    }

    // Google is the only way into accounts created here, so the password is random and never disclosed.
    const [user] = await UserModel.findOrCreate({
      where: { email },
      defaults: { email, password: crypto.randomBytes(32).toString('hex') }
    })

    if (user.totpSecret !== '') {
      res.status(401).json({
        status: 'totp_token_required',
        data: {
          tmpToken: security.authorize({
            userId: user.id,
            type: 'password_valid_needs_second_factor_token'
          })
        }
      })
      return
    }

    const [basket] = await BasketModel.findOrCreate({ where: { UserId: user.id } })
    const authenticatedUser = { data: user, bid: basket.id }
    const token = security.authorize(authenticatedUser)
    security.authenticatedUsers.put(token, authenticatedUser)
    res.json({ authentication: { token, bid: basket.id, umail: user.email } })
  }
}
