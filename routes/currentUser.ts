/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import * as challengeUtils from '../lib/challengeUtils'
import { type Request, type Response } from 'express'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'

const selectableFields = ['id', 'email', 'lastLoginIp', 'profileImage'] as const
type SelectableField = typeof selectableFields[number]

function isSelectableField (field: string): field is SelectableField {
  return (selectableFields as readonly string[]).includes(field)
}

export function retrieveLoggedInUser () {
  return (req: Request, res: Response) => {
    let user
    let response: any
    const emptyUser = { id: undefined, email: undefined, lastLoginIp: undefined, profileImage: undefined }
    try {
      if (security.verify(req.cookies.token)) {
        user = security.authenticatedUsers.get(req.cookies.token)

        const fieldsParam = typeof req.query?.fields === 'string' ? req.query.fields : ''
        const requestedFields = fieldsParam ? fieldsParam.split(',').map(f => f.trim()) : []

        const baseUser: Partial<Record<SelectableField, unknown>> = {}
        if (requestedFields.length > 0) {
          for (const field of requestedFields.filter(isSelectableField)) {
            if (user?.data?.[field] !== undefined) {
              baseUser[field] = user.data[field]
            }
          }
        } else {
          for (const field of selectableFields) {
            baseUser[field] = user?.data?.[field]
          }
        }

        response = { user: baseUser }
      } else {
        response = { user: emptyUser }
      }
    } catch (err) {
      response = { user: emptyUser }
    }
    if (req.query.callback === undefined) {
      res.json(response)
    } else {
      challengeUtils.solveIf(challenges.emailLeakChallenge, () => { return true })
      res.jsonp(response)
    }
  }
}
