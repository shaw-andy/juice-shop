/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { TestBed } from '@angular/core/testing'
import { provideRouter, withHashLocation } from '@angular/router'
import { RouterTestingHarness } from '@angular/router/testing'
import { TranslateModule } from '@ngx-translate/core'
import { config, of } from 'rxjs'
import { SearchResultComponent } from './search-result.component'
import { ProductService } from '../Services/product.service'
import { QuantityService } from '../Services/quantity.service'
import { SocketIoService } from '../Services/socket-io.service'
import { DeluxeGuard } from '../app.guard'
import { BasketService } from '../Services/basket.service'
import { SnackBarHelperService } from '../Services/snack-bar-helper.service'
import { MatDialog } from '@angular/material/dialog'
import { MatSnackBar } from '@angular/material/snack-bar'

if (typeof globalThis.ResizeObserver === 'undefined') {
  globalThis.ResizeObserver = class ResizeObserver {
    observe () {}
    unobserve () {}
    disconnect () {}
  } as any
}

const loadedProducts = [
  { id: 1, name: 'Apple Juice', price: 1.99, deluxePrice: 0.99, description: 'A', image: 'apple_juice.png' },
  { id: 2, name: 'Orange Juice', price: 2.99, deluxePrice: 1.99, description: 'O', image: 'orange_juice.png' }
]

const loadedProductNames = loadedProducts.map(product => product.name)

/**
 * Boots the real hash router and catalog component. Product and quantity
 * lookups are stubbed so the grid can finish loading without a backend.
 * The address under test is applied by the router itself.
 */
async function openCatalog () {
  const unhandledErrors: unknown[] = []
  const previousUnhandled = config.onUnhandledError
  config.onUnhandledError = (error: unknown) => {
    unhandledErrors.push(error)
  }

  const productService = {
    search: vi.fn().mockReturnValue(of(loadedProducts)),
    get: vi.fn().mockReturnValue(of({}))
  }

  TestBed.resetTestingModule()
  await TestBed.configureTestingModule({
    imports: [TranslateModule.forRoot(), SearchResultComponent],
    providers: [
      provideRouter([
        { path: 'search', component: SearchResultComponent },
        { path: 'hacking-instructor', component: SearchResultComponent },
        { path: '**', component: SearchResultComponent }
      ], withHashLocation()),
      { provide: ProductService, useValue: productService },
      { provide: QuantityService, useValue: { getAll: () => of([]) } },
      { provide: SocketIoService, useValue: { socket: () => ({ on () {}, emit () {} }) } },
      { provide: DeluxeGuard, useValue: { isDeluxe: () => false } },
      { provide: BasketService, useValue: { addToGuestBasket () {}, find: () => of({}), get: () => of({}), put: () => of({}) } },
      { provide: SnackBarHelperService, useValue: { open () {} } },
      { provide: MatDialog, useValue: { open () {} } },
      { provide: MatSnackBar, useValue: { open () {} } }
    ]
  }).compileComponents()

  const harness = await RouterTestingHarness.create()
  return {
    harness,
    productService,
    unhandledErrors,
    dispose () {
      config.onUnhandledError = previousUnhandled
    }
  }
}

function visibleProductNames (harness: RouterTestingHarness): string[] {
  const root = harness.routeNativeElement
  if (!root) {
    return []
  }
  return [...root.querySelectorAll('.name')]
    .map(element => (element.textContent ?? '').trim())
    .filter(name => name.length > 0)
}

async function flushLaterTurn () {
  await new Promise(resolve => setTimeout(resolve, 20))
}

function expectLoadedCatalog (names: string[]) {
  expect(names.length).toBeGreaterThan(0)
  for (const name of names) {
    expect(loadedProductNames).toContain(name)
  }
}

async function navigateTo (harness: RouterTestingHarness, url: string) {
  let navigationError: unknown
  try {
    await harness.navigateByUrl(url, SearchResultComponent)
  } catch (error) {
    navigationError = error
  }
  await flushLaterTurn()
  return navigationError
}

describe('product catalog with a repeated search parameter', () => {
  it('shows the loaded products for a single search parameter', async () => {
    const catalog = await openCatalog()
    try {
      const component = await catalog.harness.navigateByUrl('/search?q=Apple', SearchResultComponent)
      await flushLaterTurn()

      expect(component).toBeInstanceOf(SearchResultComponent)
      expect(catalog.productService.search).toHaveBeenCalled()
      expect(visibleProductNames(catalog.harness)).toContain('Apple Juice')
      expect(catalog.unhandledErrors).toEqual([])
    } finally {
      catalog.dispose()
    }
  })

  it('keeps the loaded products on the search route when q is repeated', async () => {
    const catalog = await openCatalog()
    try {
      const navigationError = await navigateTo(catalog.harness, '/search?q=Apple&q=Juice')

      expect(catalog.productService.search).toHaveBeenCalled()
      expect(catalog.unhandledErrors).toEqual([])
      expect(navigationError).toBeUndefined()
      expectLoadedCatalog(visibleProductNames(catalog.harness))
    } finally {
      catalog.dispose()
    }
  })

  it('keeps the loaded products on an unmatched route when q is repeated', async () => {
    const catalog = await openCatalog()
    try {
      const navigationError = await navigateTo(catalog.harness, '/not-a-real-page?q=Apple&q=Juice')

      expect(catalog.unhandledErrors).toEqual([])
      expect(navigationError).toBeUndefined()
      expectLoadedCatalog(visibleProductNames(catalog.harness))
    } finally {
      catalog.dispose()
    }
  })

  it('keeps the loaded products on the hacking instructor route when q is repeated', async () => {
    const catalog = await openCatalog()
    try {
      const navigationError = await navigateTo(catalog.harness, '/hacking-instructor?q=Apple&q=Juice')

      expect(catalog.unhandledErrors).toEqual([])
      expect(navigationError).toBeUndefined()
      expectLoadedCatalog(visibleProductNames(catalog.harness))
    } finally {
      catalog.dispose()
    }
  })

  it('keeps the loaded products when a later navigation repeats q', async () => {
    const catalog = await openCatalog()
    try {
      const firstNavigationError = await navigateTo(catalog.harness, '/search?q=Apple')
      expect(firstNavigationError).toBeUndefined()
      expect(visibleProductNames(catalog.harness)).toContain('Apple Juice')

      const navigationError = await navigateTo(catalog.harness, '/search?q=Apple&q=Juice')

      expect(catalog.unhandledErrors).toEqual([])
      expect(navigationError).toBeUndefined()
      expectLoadedCatalog(visibleProductNames(catalog.harness))
    } finally {
      catalog.dispose()
    }
  })
})
