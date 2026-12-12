import fs from 'node:fs/promises'
import yaml from 'js-yaml'
import { type NextFunction, type Request, type Response } from 'express'

import * as accuracy from '../lib/accuracy'
import * as challengeUtils from '../lib/challengeUtils'
import { type ChallengeKey } from '@juice-shop/models/challenge'

const FixesDir = 'data/static/codefixes'

interface codeFix {
  fixes: string[]
  correct: number
}

const loadCodeFixes = async () => {
  const codeFixes = new Map<string, codeFix>()
  const files = (await fs.readdir(FixesDir)).sort()
  for (const file of files) {
    const metadata = file.split('_')
    if (metadata.length < 2) continue
    const key = metadata[0]
    const fix = await fs.readFile(`${FixesDir}/${file}`, 'utf8')
    const codeFix = codeFixes.get(key) ?? { fixes: [], correct: -1 }
    codeFix.fixes.push(fix)
    if (metadata.length === 3) {
      codeFix.correct = parseInt(metadata[1], 10) - 1
    }
    codeFixes.set(key, codeFix)
  }
  return codeFixes
}

const CodeFixes = loadCodeFixes()
CodeFixes.catch(() => {})

const noFixes: Readonly<codeFix> = Object.freeze({ fixes: [], correct: -1 })

export const readFixes = async (key: unknown): Promise<Readonly<codeFix>> => {
  if (typeof key !== 'string') return noFixes
  return (await CodeFixes).get(key) ?? noFixes
}

interface FixesRequestParams {
  key: string
}

interface VerdictRequestBody {
  key: ChallengeKey
  selectedFix: number
}

export const serveCodeFixes = () => async (req: Request<FixesRequestParams, Record<string, unknown>, Record<string, unknown>>, res: Response, next: NextFunction) => {
  const key = req.params.key
  const fixData = await readFixes(key)
  if (fixData.fixes.length === 0) {
    res.status(404).json({
      error: 'No fixes found for the snippet!'
    })
    return
  }
  res.status(200).json({
    fixes: fixData.fixes
  })
}

export const checkCorrectFix = () => async (req: Request<Record<string, unknown>, Record<string, unknown>, VerdictRequestBody>, res: Response, next: NextFunction) => {
  const key = req.body.key
  const selectedFix = req.body.selectedFix
  const fixData = await readFixes(key)
  if (fixData.fixes.length === 0) {
    res.status(404).json({
      error: 'No fixes found for the snippet!'
    })
  } else {
    let explanation
    const codingChallengeInfos = await fs.readFile(`${FixesDir}/${key}.info.yml`, 'utf8').then(yaml.load, () => undefined)
    if (codingChallengeInfos) {
      const selectedFixInfo = codingChallengeInfos?.fixes.find(({ id }: { id: number }) => id === selectedFix + 1)
      if (selectedFixInfo?.explanation) explanation = res.__(selectedFixInfo.explanation)
    }
    if (selectedFix === fixData.correct) {
      await challengeUtils.solveFixIt(key)
      res.status(200).json({
        verdict: true,
        explanation
      })
    } else {
      accuracy.storeFixItVerdict(key, false)
      res.status(200).json({
        verdict: false,
        explanation
      })
    }
  }
}
