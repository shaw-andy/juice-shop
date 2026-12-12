/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import './helpers/ctfShownPreload.mjs'
import { registerCtfFlagBroadcastTests } from './helpers/ctfFlagBroadcastSuite'

registerCtfFlagBroadcastTests(true)
