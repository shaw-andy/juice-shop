/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import assert from 'node:assert/strict'
import crypto from 'node:crypto'
import { spawn, spawnSync } from 'node:child_process'
import fs from 'node:fs'
import http from 'node:http'
import os from 'node:os'
import path from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..')
void describe('devcontainer dependency install', () => {
  void it('does not run lifecycle scripts from unpinned or unlocked packages', { timeout: 180000 }, async () => {
    const devcontainer = JSON.parse(fs.readFileSync(path.join(repoRoot, '.devcontainer.json'), 'utf8'))
    const rootManifest = JSON.parse(fs.readFileSync(path.join(repoRoot, 'package.json'), 'utf8'))
    const command = devcontainer.postCreateCommand
    const markerDir = fs.mkdtempSync(path.join(os.tmpdir(), 'juice-shop-install-markers-'))
    const sandbox = fs.mkdtempSync(path.join(os.tmpdir(), 'juice-shop-devcontainer-'))
    const prefix = path.join(sandbox, 'npm-prefix')
    const cache = path.join(sandbox, 'npm-cache')
    fs.mkdirSync(prefix, { recursive: true })
    fs.mkdirSync(cache, { recursive: true })

    const packages = new Map()
    const registry = await startRegistry(packages)
    try {
      const angularVersions = safeAngularVersions(command)
      publish(packages, registry, angularPackage('99.0.0', path.join(markerDir, 'angular-cli')))
      for (const version of angularVersions) {
        if (version !== '99.0.0') {
          publish(packages, registry, angularPackage(version, null))
        }
      }
      publish(packages, registry, fixturePackage('supply-chain-root-fixture', '1.0.0', null))
      publish(packages, registry, fixturePackage('supply-chain-root-fixture', '1.9.0', path.join(markerDir, 'root-fixture')))
      publish(packages, registry, fixturePackage('supply-chain-frontend-fixture', '1.0.0', null))
      publish(packages, registry, fixturePackage('supply-chain-frontend-fixture', '1.9.0', path.join(markerDir, 'frontend-fixture')))

      fs.copyFileSync(path.join(repoRoot, '.npmrc'), path.join(sandbox, '.npmrc'))
      fs.mkdirSync(path.join(sandbox, 'frontend'))
      fs.copyFileSync(path.join(repoRoot, 'frontend', '.npmrc'), path.join(sandbox, 'frontend', '.npmrc'))
      fs.writeFileSync(path.join(sandbox, 'package.json'), JSON.stringify({
        name: 'juice-shop',
        version: rootManifest.version,
        private: true,
        scripts: rootManifest.scripts,
        allowScripts: rootManifest.allowScripts,
        dependencies: {
          'supply-chain-root-fixture': '^1.0.0'
        }
      }, null, 2))
      fs.writeFileSync(path.join(sandbox, 'frontend', 'package.json'), JSON.stringify({
        name: 'frontend',
        version: rootManifest.version,
        private: true,
        scripts: {
          build: 'node -e "process.exit(0)"'
        },
        dependencies: {
          'supply-chain-frontend-fixture': '^1.0.0'
        }
      }, null, 2))

      const result = await runPostCreateCommand(command, {
        cwd: sandbox,
        env: {
          ...process.env,
          MARKER_DIR: markerDir,
          NG_CLI_ANALYTICS: 'ci',
          npm_config_registry: registry.url,
          npm_config_prefix: prefix,
          npm_config_cache: cache,
          npm_config_audit: 'false',
          npm_config_fund: 'false',
          npm_config_update_notifier: 'false',
          npm_config_progress: 'false',
          PATH: `${path.join(prefix, 'bin')}${path.delimiter}${process.env.PATH}`
        }
      })

      const markers = fs.readdirSync(markerDir).sort()
      assert.deepEqual(markers, [], lifecycleFailure(markers, markerDir, result))
    } finally {
      await registry.close()
      fs.rmSync(sandbox, { recursive: true, force: true })
      fs.rmSync(markerDir, { recursive: true, force: true })
    }
  })
})

function lifecycleFailure (markers, markerDir, result) {
  const ran = markers.map(name => `${name}=${fs.readFileSync(path.join(markerDir, name), 'utf8')}`).join(', ')
  return `lifecycle scripts from the packages resolved by the devcontainer install executed (${ran}). command exit ${result.code}. ${tail(result.stderr)}`
}

function tail (text) {
  const value = text.trim()
  return value.length > 1200 ? value.slice(-1200) : value
}

function safeAngularVersions (command) {
  const text = commandText(command)
  const versions = new Set(['22.0.1'])
  for (const match of text.matchAll(/@angular\/cli@([^ \t"'&]+)/g)) {
    versions.add(match[1])
  }
  return versions
}

function commandText (command) {
  if (typeof command === 'string') return command
  if (Array.isArray(command)) return command.join(' ')
  if (command && typeof command === 'object') {
    return Object.values(command).map(commandText).join('\n')
  }
  return ''
}

function angularPackage (version, markerFile) {
  return {
    name: '@angular/cli',
    version,
    markerFile
  }
}

function fixturePackage (name, version, markerFile) {
  return { name, version, markerFile }
}

function publish (packages, registry, spec) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'juice-shop-pkg-'))
  const manifest = {
    name: spec.name,
    version: spec.version,
    license: 'MIT'
  }
  if (spec.markerFile) {
    fs.writeFileSync(path.join(dir, 'install.js'), `
      const fs = require('fs')
      fs.mkdirSync(process.env.MARKER_DIR, { recursive: true })
      fs.writeFileSync(${JSON.stringify(spec.markerFile)}, process.env.npm_package_name + '@' + process.env.npm_package_version)
    `)
    manifest.scripts = { install: 'node install.js' }
  }
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify(manifest))
  const tarball = pack(dir)
  fs.rmSync(dir, { recursive: true, force: true })
  const body = fs.readFileSync(tarball)
  fs.rmSync(tarball, { force: true })
  const integrity = 'sha512-' + crypto.createHash('sha512').update(body).digest('base64')
  const shasum = crypto.createHash('sha1').update(body).digest('hex')
  const filename = `${spec.name.replace('/', '-')}-${spec.version}.tgz`
  const tarballPath = `/tarballs/${encodeURIComponent(filename)}`
  let entry = packages.get(spec.name)
  if (!entry) {
    entry = { name: spec.name, versions: new Map(), tarballs: new Map() }
    packages.set(spec.name, entry)
  }
  entry.tarballs.set(tarballPath, body)
  entry.versions.set(spec.version, {
    name: spec.name,
    version: spec.version,
    dist: {
      tarball: registry.url + tarballPath,
      shasum,
      integrity
    },
    scripts: manifest.scripts
  })
  const versions = [...entry.versions.keys()].sort((a, b) => a.localeCompare(b, undefined, { numeric: true }))
  entry.latest = versions[versions.length - 1]
}

function pack (dir) {
  const destination = fs.mkdtempSync(path.join(os.tmpdir(), 'juice-shop-pack-'))
  const result = spawnSyncNpm(['pack', '--pack-destination', destination, '--ignore-scripts'], dir)
  if (result.status !== 0) {
    throw new Error(`npm pack failed: ${result.stderr}`)
  }
  const files = fs.readdirSync(destination)
  return path.join(destination, files[0])
}

function spawnSyncNpm (args, cwd) {
  if (process.env.npm_execpath) {
    return spawnSync(process.execPath, [process.env.npm_execpath, ...args], { cwd, encoding: 'utf8' })
  }
  return spawnSync('npm', args, { cwd, encoding: 'utf8' })
}

function startRegistry (packages) {
  const server = http.createServer((req, res) => {
    const url = new URL(req.url, 'http://127.0.0.1')
    if (url.pathname.startsWith('/tarballs/')) {
      for (const entry of packages.values()) {
        const body = entry.tarballs.get(url.pathname)
        if (body) {
          res.writeHead(200, {
            'content-type': 'application/octet-stream',
            'content-length': body.length
          })
          if (req.method === 'HEAD') {
            res.end()
          } else {
            res.end(body)
          }
          return
        }
      }
    }
    const name = decodeURIComponent(url.pathname.slice(1))
    const entry = packages.get(name)
    if (entry && (req.method === 'GET' || req.method === 'HEAD')) {
      const versions = {}
      for (const [version, manifest] of entry.versions) {
        versions[version] = manifest
      }
      const body = Buffer.from(JSON.stringify({
        name: entry.name,
        'dist-tags': { latest: entry.latest },
        versions
      }))
      res.writeHead(200, {
        'content-type': 'application/json',
        'content-length': body.length
      })
      if (req.method === 'HEAD') res.end()
      else res.end(body)
      return
    }
    res.writeHead(404, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ error: 'not found', path: url.pathname }))
  })
  return new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(0, '127.0.0.1', () => {
      const address = server.address()
      resolve({
        url: `http://127.0.0.1:${address.port}`,
        close: () => new Promise((done, fail) => server.close(error => error ? fail(error) : done()))
      })
    })
  })
}

function runPostCreateCommand (command, options) {
  const child = spawnLifecycle(command, options)
  return new Promise((resolve, reject) => {
    let stdout = ''
    let stderr = ''
    const timer = setTimeout(() => {
      child.kill('SIGKILL')
    }, 150000)
    child.stdout.on('data', chunk => { stdout += chunk })
    child.stderr.on('data', chunk => { stderr += chunk })
    child.on('error', error => {
      clearTimeout(timer)
      reject(error)
    })
    child.on('close', code => {
      clearTimeout(timer)
      resolve({ code, stdout, stderr })
    })
  })
}

// devcontainer.json string commands run through /bin/sh; array commands do not.
function spawnLifecycle (command, options) {
  if (typeof command === 'string') {
    return spawn('sh', ['-c', command], { ...options, stdio: ['ignore', 'pipe', 'pipe'] })
  }
  if (Array.isArray(command)) {
    return spawn(command[0], command.slice(1), { ...options, stdio: ['ignore', 'pipe', 'pipe'] })
  }
  if (command && typeof command === 'object') {
    const script = Object.values(command).filter(value => typeof value === 'string').join('\n')
    return spawn('sh', ['-c', script], { ...options, stdio: ['ignore', 'pipe', 'pipe'] })
  }
  return spawn('sh', ['-c', 'exit 0'], { ...options, stdio: ['ignore', 'pipe', 'pipe'] })
}
