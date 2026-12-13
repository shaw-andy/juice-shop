/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import * as utils from '../lib/utils'
import * as challengeUtils from '../lib/challengeUtils'
import {
  Model,
  type InferAttributes,
  type InferCreationAttributes,
  DataTypes,
  type CreationOptional,
  type Sequelize
} from 'sequelize'
import { type BasketItemModel } from './basketitem'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'

class Product extends Model<
InferAttributes<Product>,
InferCreationAttributes<Product>
> {
  declare id: CreationOptional<number>
  declare name: string
  declare description: string
  declare price: number
  declare deluxePrice: number
  declare image: string
  declare BasketItem?: CreationOptional<BasketItemModel> // Note this is optional since it's only populated when explicitly requested in code
}

// The frontend appends the image name to a fixed relative folder URL, so anything that browsers
// treat as a path separator, dot segment, query, fragment or CSS string delimiter must be refused.
const isPlainFileName = (image: unknown) => {
  if (typeof image !== 'string' || image === '' || image === '.' || image === '..') return false
  if (/[/\\%?#'"<>]/.test(image)) return false
  return ![...image].some(char => char.charCodeAt(0) < 0x20 || char.charCodeAt(0) === 0x7f)
}

const ProductModelInit = (sequelize: Sequelize) => {
  Product.init(
    {
      id: {
        type: DataTypes.INTEGER,
        primaryKey: true,
        autoIncrement: true
      },
      name: DataTypes.STRING,
      description: {
        type: DataTypes.STRING,
        set (description: string) {
          if (utils.isChallengeEnabled(challenges.restfulXssChallenge)) {
            challengeUtils.solveIf(challenges.restfulXssChallenge, () => {
              return description?.includes('<iframe src="javascript:alert(`xss`)">') ?? false
            })
          } else {
            description = security.sanitizeSecure(description)
          }
          this.setDataValue('description', description)
        }
      },
      price: DataTypes.DECIMAL,
      deluxePrice: DataTypes.DECIMAL,
      image: {
        type: DataTypes.STRING,
        validate: {
          isPlainFileName (image: unknown) {
            if (!isPlainFileName(image)) {
              throw new Error('Product image must be a plain file name inside the product image folder.')
            }
          }
        }
      }
    },
    {
      tableName: 'Products',
      sequelize,
      paranoid: true
    }
  )
}

export { Product as ProductModel, ProductModelInit }
