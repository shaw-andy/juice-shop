/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import {
  Model,
  type InferAttributes,
  type InferCreationAttributes,
  DataTypes,
  type Sequelize
} from 'sequelize'

class TotpTimeStep extends Model<
InferAttributes<TotpTimeStep>,
InferCreationAttributes<TotpTimeStep>
> {
  declare UserId: number
  declare lastTimeStep: number
}

// Kept out of the Users table so its column layout (relied upon by UNION-based SQLi challenges) stays unchanged
const TotpTimeStepModelInit = (sequelize: Sequelize) => {
  TotpTimeStep.init(
    {
      UserId: {
        type: DataTypes.INTEGER,
        primaryKey: true
      },
      lastTimeStep: {
        type: DataTypes.INTEGER,
        allowNull: false
      }
    },
    {
      tableName: 'TotpTimeSteps',
      sequelize
    }
  )
}

export { TotpTimeStep as TotpTimeStepModel, TotpTimeStepModelInit }
