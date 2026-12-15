/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import config from 'config'
import { Server } from 'socket.io'
import { notifications, challenges } from '../../data/datacache'
import * as challengeUtils from '../challengeUtils'
import * as security from '../insecurity'
import logger from '../logger'
import * as utils from '../utils'

let firstConnectedSocket: any = null

const globalWithSocketIO = global as typeof globalThis & {
  io: Server
}

const guarded = (event: string, handler: (data: any) => void) => (data: any) => {
  try {
    handler(data)
  } catch (err) {
    logger.warn(`Error while handling websocket event ${event}: ${utils.getErrorMessage(err)}`)
  }
}

const registerWebsocketEvents = (server: any) => {
  const io = new Server(server, { cors: { origin: 'http://localhost:4200' } })
  globalWithSocketIO.io = io

  io.on('connection', (socket: any) => {
    if (firstConnectedSocket === null) {
      socket.emit('server started')
      firstConnectedSocket = socket.id
    }

    notifications.forEach((notification: any) => {
      socket.emit('challenge solved', notification)
    })

    socket.on('notification received', guarded('notification received', (data: any) => {
      const i = notifications.findIndex(({ flag }: any) => flag === data)
      if (i > -1) {
        notifications.splice(i, 1)
      }
    }))

    socket.on('verifyLocalXssChallenge', guarded('verifyLocalXssChallenge', (data: any) => {
      if (typeof data !== 'string') return
      challengeUtils.solveIf(challenges.localXssChallenge, () => { return data.includes('<iframe src="javascript:alert(`xss`)">') })
      challengeUtils.solveIf(challenges.xssBonusChallenge, () => { return data.includes(config.get('challenges.xssBonusPayload')) })
    }))

    socket.on('verifySvgInjectionChallenge', guarded('verifySvgInjectionChallenge', (data: any) => {
      if (typeof data !== 'string') return
      challengeUtils.solveIf(challenges.svgInjectionChallenge, () => { return data.match(/.*\.\.\/\.\.\/\.\.[\w/-]*?\/redirect\?to=https?:\/\/cataas.com\/cat.*/) && security.isRedirectAllowed(data) })
    }))

    socket.on('verifyCloseNotificationsChallenge', guarded('verifyCloseNotificationsChallenge', (data: any) => {
      challengeUtils.solveIf(challenges.closeNotificationsChallenge, () => { return Array.isArray(data) && data.length > 1 })
    }))
  })
}

export default registerWebsocketEvents
