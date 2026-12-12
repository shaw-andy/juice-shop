/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import config from 'config'
import { Server } from 'socket.io'
import { notifications, challenges } from '../../data/datacache'
import * as challengeUtils from '../challengeUtils'
import * as security from '../insecurity'
import * as utils from '../utils'

let firstConnectedSocket: any = null

const globalWithSocketIO = global as typeof globalThis & {
  io: Server
}

const tokenFromHandshake = (handshake: any): string | undefined => {
  const cookieToken = String(handshake?.headers?.cookie ?? '')
    .split(';')
    .map((part) => part.trim().split('='))
    .find(([name]) => name === 'token')?.[1]
  return utils.jwtFrom(handshake) ?? (cookieToken ? decodeURIComponent(cookieToken) : undefined)
}

const registerWebsocketEvents = (server: any) => {
  const io = new Server(server, { cors: { origin: 'http://localhost:4200' } })
  globalWithSocketIO.io = io

  io.on('connection', (socket: any) => {
    if (firstConnectedSocket === null) {
      socket.emit('server started')
      firstConnectedSocket = socket.id
    }

    const userId: number | undefined = security.authenticatedUsers.get(tokenFromHandshake(socket.handshake))?.data?.id
    if (userId !== undefined) {
      socket.join(challengeUtils.userRoom(userId))
    }

    notifications.forEach((notification: any) => {
      const flag = challengeUtils.flagFor(notification, userId)
      socket.emit('challenge solved', flag !== undefined ? { ...notification, flag } : notification)
    })

    socket.on('notification received', (data: any) => {
      const i = notifications.findIndex(({ key }: any) => key === data)
      if (i > -1) {
        notifications.splice(i, 1)
      }
    })

    socket.on('verifyLocalXssChallenge', (data: any) => {
      challengeUtils.runAsUser(userId, () => {
        challengeUtils.solveIf(challenges.localXssChallenge, () => { return data?.includes('<iframe src="javascript:alert(`xss`)">') ?? false })
        challengeUtils.solveIf(challenges.xssBonusChallenge, () => { return data?.includes(config.get('challenges.xssBonusPayload')) ?? false })
      })
    })

    socket.on('verifySvgInjectionChallenge', (data: any) => {
      challengeUtils.runAsUser(userId, () => {
        challengeUtils.solveIf(challenges.svgInjectionChallenge, () => { return data?.match(/.*\.\.\/\.\.\/\.\.[\w/-]*?\/redirect\?to=https?:\/\/cataas.com\/cat.*/) && security.isRedirectAllowed(data) })
      })
    })

    socket.on('verifyCloseNotificationsChallenge', (data: any) => {
      challengeUtils.runAsUser(userId, () => {
        challengeUtils.solveIf(challenges.closeNotificationsChallenge, () => { return Array.isArray(data) && data.length > 1 })
      })
    })
  })
}

export default registerWebsocketEvents
