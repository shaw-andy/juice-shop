/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import {
  Model,
  type InferAttributes,
  type InferCreationAttributes,
  DataTypes,
  type CreationOptional,
  Op,
  type Sequelize
} from 'sequelize'

class Wallet extends Model<
InferAttributes<Wallet>,
InferCreationAttributes<Wallet>
> {
  declare UserId: number
  declare id: CreationOptional<number>
  declare balance: CreationOptional<number>
}

const WalletModelInit = (sequelize: Sequelize) => {
  Wallet.init(
    {
      UserId: {
        type: DataTypes.INTEGER
      },
      id: {
        type: DataTypes.INTEGER,
        primaryKey: true,
        autoIncrement: true
      },
      balance: {
        type: DataTypes.INTEGER,
        validate: {
          isInt: true
        },
        defaultValue: 0
      }
    },
    {
      tableName: 'Wallets',
      sequelize
    }
  )
}

// The balance check and the subtraction must stay one UPDATE so concurrent charges cannot both pass the check.
async function chargeWallet (UserId: number, amount: number) {
  const [[, affectedRows]] = await Wallet.decrement({ balance: amount }, {
    where: { UserId, balance: { [Op.gte]: amount } }
  }) as unknown as [[unknown, number]]
  return affectedRows > 0
}

export { Wallet as WalletModel, WalletModelInit, chargeWallet }
