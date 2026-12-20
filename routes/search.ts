/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'
import { Op } from 'sequelize'

import * as utils from '../lib/utils'
import * as models from '../models/index'
import { UserModel } from '../models/user'
import { challenges } from '../data/datacache'
import * as challengeUtils from '../lib/challengeUtils'

class ErrorWithParent extends Error {
  parent: Error | undefined
}

const PASSWORD_HASH_PATTERN = /[0-9a-f]{32}/
const ACCOUNT_BATCH_SIZE = 100

// Runs on the public search path: only read Users once the results contain an MD5 hash (see security.hash),
// and never load the whole table in a single query.
async function containsAllAccounts (dataString: string) {
  if (!PASSWORD_HASH_PATTERN.test(dataString)) {
    return false
  }
  let lastId = 0
  for (;;) {
    const batch = await UserModel.findAll({
      attributes: ['id', 'email', 'password'],
      where: { id: { [Op.gt]: lastId } },
      order: [['id', 'ASC']],
      limit: lastId === 0 ? 1 : ACCOUNT_BATCH_SIZE
    })
    if (batch.length === 0) {
      return lastId > 0
    }
    for (const user of batch) {
      if (!utils.containsOrEscaped(dataString, user.email) || !dataString.includes(user.password)) {
        return false
      }
    }
    lastId = batch[batch.length - 1].id
  }
}

// vuln-code-snippet start unionSqlInjectionChallenge dbSchemaChallenge
export function searchProducts () {
  return (req: Request, res: Response, next: NextFunction) => {
    let criteria: any = req.query.q === 'undefined' ? '' : req.query.q ?? ''
    criteria = (criteria.length <= 200) ? criteria : criteria.substring(0, 200)
    models.sequelize.query(`SELECT * FROM Products WHERE ((name LIKE '%${criteria}%' OR description LIKE '%${criteria}%') AND deletedAt IS NULL) ORDER BY name`) // vuln-code-snippet vuln-line unionSqlInjectionChallenge dbSchemaChallenge
      .then(([products]: any) => {
        const dataString = JSON.stringify(products)
        if (challengeUtils.notSolved(challenges.unionSqlInjectionChallenge)) { // vuln-code-snippet hide-start
          containsAllAccounts(dataString).then(solved => {
            if (solved) {
              challengeUtils.solve(challenges.unionSqlInjectionChallenge)
            }
          }).catch((error: Error) => {
            next(error)
          })
        }
        if (challengeUtils.notSolved(challenges.dbSchemaChallenge)) {
          let solved = true
          void models.sequelize.query('SELECT sql FROM sqlite_master').then(([data]: any) => {
            const tableDefinitions = utils.queryResultToJson(data)
            if (tableDefinitions.data?.length) {
              for (let i = 0; i < tableDefinitions.data.length; i++) {
                if (tableDefinitions.data[i].sql) {
                  solved = solved && utils.containsOrEscaped(dataString, tableDefinitions.data[i].sql)
                  if (!solved) {
                    break
                  }
                }
              }
              if (solved) {
                challengeUtils.solve(challenges.dbSchemaChallenge)
              }
            }
          })
        } // vuln-code-snippet hide-end
        for (let i = 0; i < products.length; i++) {
          products[i].name = req.__(products[i].name)
          products[i].description = req.__(products[i].description)
        }
        res.json(utils.queryResultToJson(products))
      }).catch((error: ErrorWithParent) => {
        next(error.parent)
      })
  }
}
// vuln-code-snippet end unionSqlInjectionChallenge dbSchemaChallenge
