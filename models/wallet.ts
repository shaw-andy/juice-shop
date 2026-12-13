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
  type Sequelize,
  literal,
  Op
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

async function debitWallet (UserId: number, amount: number) {
  if (typeof amount !== 'number' || !Number.isFinite(amount) || amount < 0) {
    return false
  }
  const [affectedRows] = await Wallet.update(
    { balance: literal(`balance - ${amount}`) as unknown as number },
    { where: { UserId, balance: { [Op.gte]: amount } } }
  )
  return affectedRows > 0
}

export { Wallet as WalletModel, WalletModelInit, debitWallet }
