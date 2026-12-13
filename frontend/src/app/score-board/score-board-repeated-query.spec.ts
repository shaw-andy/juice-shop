/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { PlatformLocation } from '@angular/common'
import { provideHttpClient, withInterceptorsFromDi } from '@angular/common/http'
import { provideHttpClientTesting } from '@angular/common/http/testing'
import { ChangeDetectorRef, Component } from '@angular/core'
import { type ComponentFixture, TestBed } from '@angular/core/testing'
import { NavigationEnd, provideRouter, Router, RouterOutlet, withHashLocation } from '@angular/router'
import { MatIconModule } from '@angular/material/icon'
import { TranslateModule } from '@ngx-translate/core'
import { config as rxjsConfig, firstValueFrom, Subject } from 'rxjs'
import { filter, take } from 'rxjs/operators'

import { type Challenge } from '../Models/challenge.model'
import { ChallengeService } from '../Services/challenge.service'
import { ConfigurationService } from '../Services/configuration.service'
import { HintService } from '../Services/hint.service'
import { SocketIoService } from '../Services/socket-io.service'
import { ScoreBoardComponent } from './score-board.component'

@Component({
  selector: 'app-scoreboard-repeated-query-host',
  template: '<router-outlet />',
  imports: [RouterOutlet]
})
class ScoreboardHostComponent {}

function createChallenge (challengeOverwrites: Partial<Challenge>): Challenge {
  return {
    name: 'foobar',
    key: 'challenge-1',
    category: 'category-blue',
    difficulty: 3,
    description: 'A searchable description',
    tags: '',
    disabledEnv: null,
    solved: false,
    tutorialOrder: null,
    hasTutorial: false,
    hasSnippet: false,
    codingChallengeStatus: 0,
    mitigationUrl: '',
    hasCodingChallenge: false,
    ...challengeOverwrites
  }
}

/**
 * Opens the public hash route the way a shopper's browser does. The platform
 * location hash is the address, HashLocationStrategy reads it, and the router
 * parses the query. The challenge catalog arrives only after that parse.
 */
async function openScoreboard (hashRoute: string, uncaught: unknown[]): Promise<{ fixture: ComponentFixture<ScoreboardHostComponent>, scoreBoard: ScoreBoardComponent }> {
  const challenges$ = new Subject<Challenge[]>()
  const hints$ = new Subject<unknown[]>()
  const configuration$ = new Subject<unknown>()

  await TestBed.configureTestingModule({
    imports: [
      TranslateModule.forRoot(),
      MatIconModule,
      ScoreboardHostComponent
    ],
    providers: [
      provideRouter([
        { path: 'score-board', component: ScoreBoardComponent }
      ], withHashLocation()),
      {
        provide: ChallengeService,
        useValue: { find: () => challenges$ }
      },
      {
        provide: HintService,
        useValue: { getAll: () => hints$, put: () => hints$ }
      },
      {
        provide: ConfigurationService,
        useValue: {
          getApplicationConfiguration: () => configuration$
        }
      },
      {
        provide: SocketIoService,
        useValue: { socket: () => ({ on () {}, off () {} }) }
      },
      provideHttpClient(withInterceptorsFromDi()),
      provideHttpClientTesting()
    ]
  }).compileComponents()

  rxjsConfig.onUnhandledError = (err) => {
    uncaught.push(err)
  }

  const platform = TestBed.inject(PlatformLocation)
  platform.replaceState(null, '', `http://localhost:3000/${hashRoute}`)
  const router = TestBed.inject(Router)
  const navigated = firstValueFrom(router.events.pipe(filter(event => event instanceof NavigationEnd), take(1)))
  router.initialNavigation()
  const fixture = TestBed.createComponent(ScoreboardHostComponent)
  fixture.detectChanges()
  await navigated
  fixture.detectChanges()
  await fixture.whenStable()

  challenges$.next([
    createChallenge({
      name: 'Challenge 1',
      key: 'challenge-1',
      category: 'category-blue',
      difficulty: 1,
      description: 'alpha description',
      solved: true
    }),
    createChallenge({
      name: 'Challenge 2',
      key: 'challenge-2',
      category: 'category-red',
      difficulty: 3,
      description: 'beta description',
      solved: false
    })
  ])
  hints$.next([])
  configuration$.next({
    challenges: {
      restrictToTutorialsFirst: false,
      codingChallengesEnabled: 'solved',
      showHints: true,
      showMitigations: true
    },
    ctf: { showFlagsInNotifications: true },
    hackingInstructor: { isEnabled: true }
  })
  fixture.detectChanges()
  await fixture.whenStable()
  await new Promise(resolve => setTimeout(resolve, 0))

  const scoreBoardDebug = fixture.debugElement.query(node => node.componentInstance instanceof ScoreBoardComponent)
  const scoreBoard = scoreBoardDebug?.componentInstance as ScoreBoardComponent
  if (!scoreBoard || !scoreBoardDebug) {
    throw new Error(`scoreboard did not activate platformHash=${platform.hash} url=${router.url}`)
  }
  scoreBoardDebug.injector.get(ChangeDetectorRef).detectChanges()
  return { fixture, scoreBoard }
}

function expectScoreboardUsable (fixture: ComponentFixture<ScoreboardHostComponent>, scoreBoard: ScoreBoardComponent, uncaught: unknown[]): void {
  expect(uncaught).toEqual([])
  expect(scoreBoard.isInitialized).toBe(true)
  expect(fixture.nativeElement.querySelector('mat-spinner')).toBeNull()
  expect(fixture.nativeElement.querySelector('challenges-unavailable-warning, .challenges, .empty-challenges')).not.toBeNull()

  scoreBoard.onChallengeSolvedWebsocket({
    key: 'challenge-2',
    name: 'Challenge 2',
    challenge: '',
    flag: '',
    hidden: false,
    isRestore: false
  })
  scoreBoardDebugDetect(fixture)
  expect(scoreBoard.isInitialized).toBe(true)
  expect(fixture.nativeElement.querySelector('mat-spinner')).toBeNull()
  expect(fixture.nativeElement.querySelector('challenges-unavailable-warning, .challenges, .empty-challenges')).not.toBeNull()
}

function scoreBoardDebugDetect (fixture: ComponentFixture<ScoreboardHostComponent>): void {
  const scoreBoardDebug = fixture.debugElement.query(node => node.componentInstance instanceof ScoreBoardComponent)
  scoreBoardDebug.injector.get(ChangeDetectorRef).detectChanges()
}

describe('Scoreboard repeated query parameters', () => {
  const uncaught: unknown[] = []

  afterEach(() => {
    uncaught.length = 0
    rxjsConfig.onUnhandledError = null
  })

  it('keeps the challenge list usable when search text is a single value', async () => {
    const { fixture, scoreBoard } = await openScoreboard('#/score-board?searchQuery=challenge', uncaught)
    expectScoreboardUsable(fixture, scoreBoard, uncaught)
    expect(scoreBoard.filteredChallenges.length).toBeGreaterThan(0)
  })

  it('does not leave the scoreboard on the loading spinner when search text is repeated', async () => {
    const { fixture, scoreBoard } = await openScoreboard('#/score-board?searchQuery=a&searchQuery=b', uncaught)
    expectScoreboardUsable(fixture, scoreBoard, uncaught)
  })

  it('does not leave the scoreboard on the loading spinner when difficulty is repeated', async () => {
    const { fixture, scoreBoard } = await openScoreboard('#/score-board?difficulties=1&difficulties=3', uncaught)
    expectScoreboardUsable(fixture, scoreBoard, uncaught)
  })

  it('does not leave the scoreboard on the loading spinner when tags are repeated', async () => {
    const { fixture, scoreBoard } = await openScoreboard('#/score-board?tags=easy&tags=hard', uncaught)
    expectScoreboardUsable(fixture, scoreBoard, uncaught)
  })

  it('does not leave the scoreboard on the loading spinner when categories are repeated', async () => {
    const { fixture, scoreBoard } = await openScoreboard('#/score-board?categories=blue&categories=red', uncaught)
    expectScoreboardUsable(fixture, scoreBoard, uncaught)
  })
})
