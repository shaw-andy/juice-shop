/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import {
  type CreationOptional,
  type InferAttributes,
  type InferCreationAttributes,
  Model,
  DataTypes,
  Op,
  ValidationError,
  type Sequelize
} from 'sequelize'

const MAX_ADDRESSES_PER_USER = 20

class Address extends Model<
InferAttributes<Address>,
InferCreationAttributes<Address>
> {
  declare UserId: number
  declare id: CreationOptional<number>
  declare fullName: string
  declare mobileNum: number
  declare zipCode: string
  declare streetAddress: string
  declare city: string
  declare state: string | null
  declare country: string
}

const AddressModelInit = (sequelize: Sequelize) => {
  Address.init(
    {
      UserId: {
        type: DataTypes.INTEGER
      },
      id: {
        type: DataTypes.INTEGER,
        primaryKey: true,
        autoIncrement: true
      },
      fullName: {
        type: DataTypes.STRING,
        validate: {
          len: [1, 160]
        }
      },
      mobileNum: {
        type: DataTypes.INTEGER,
        validate: {
          isInt: true,
          min: 1000000,
          max: 9999999999
        }
      },
      zipCode: {
        type: DataTypes.STRING,
        validate: {
          len: [1, 8]
        }
      },
      streetAddress: {
        type: DataTypes.STRING,
        validate: {
          len: [1, 160]
        }
      },
      city: {
        type: DataTypes.STRING,
        validate: {
          len: [1, 160]
        }
      },
      state: {
        type: DataTypes.STRING,
        validate: {
          len: [0, 160]
        }
      },
      country: {
        type: DataTypes.STRING,
        validate: {
          len: [1, 160]
        }
      }
    },
    {
      tableName: 'Addresses',
      hooks: {
        // Checked after the insert (by rank of the new id) so concurrent creates cannot all slip past a pre-insert count
        afterCreate: async (address: Address) => {
          if (address.UserId == null) return
          const rank = await Address.count({ where: { UserId: address.UserId, id: { [Op.lte]: address.id } } })
          if (rank > MAX_ADDRESSES_PER_USER) {
            await address.destroy()
            throw new ValidationError(`An account can store at most ${MAX_ADDRESSES_PER_USER} addresses.`, [])
          }
        }
      },
      sequelize
    }
  )
}

export { Address as AddressModel, AddressModelInit, MAX_ADDRESSES_PER_USER }
