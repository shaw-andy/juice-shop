/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { ErrorHandler } from '@angular/core'
import { type ComponentFixture, TestBed } from '@angular/core/testing'
import { provideHttpClient, withInterceptorsFromDi } from '@angular/common/http'
import { provideHttpClientTesting } from '@angular/common/http/testing'
import { MatCardModule } from '@angular/material/card'
import { MatDividerModule } from '@angular/material/divider'
import { MatFormFieldModule } from '@angular/material/form-field'
import { MatGridListModule } from '@angular/material/grid-list'
import { MatIconModule } from '@angular/material/icon'
import { MatPaginatorModule } from '@angular/material/paginator'
import { MatSnackBar, MatSnackBarModule } from '@angular/material/snack-bar'
import { MatTableModule } from '@angular/material/table'
import { MatTooltipModule } from '@angular/material/tooltip'
import { RouterTestingModule } from '@angular/router/testing'
import { TranslateModule } from '@ngx-translate/core'
import { of } from 'rxjs'
import { OrderHistoryService } from '../Services/order-history.service'
import { ProductService } from '../Services/product.service'
import { QuantityService } from '../Services/quantity.service'
import { AccountingComponent } from './accounting.component'

class RecordingErrorHandler implements ErrorHandler {
  errors: unknown[] = []

  handleError (error: unknown) {
    this.errors.push(error)
  }
}

describe('Accounting inventory with a missing stock row', () => {
  let productService: {
    search: ReturnType<typeof vi.fn>
    get: ReturnType<typeof vi.fn>
    put: ReturnType<typeof vi.fn>
  }
  let quantityService: {
    getAll: ReturnType<typeof vi.fn>
    put: ReturnType<typeof vi.fn>
  }
  let orderHistoryService: {
    getAll: ReturnType<typeof vi.fn>
    toggleDeliveryStatus: ReturnType<typeof vi.fn>
  }
  let errors: RecordingErrorHandler

  beforeEach(async () => {
    errors = new RecordingErrorHandler()
    quantityService = {
      getAll: vi.fn().mockName('QuantityService.getAll'),
      put: vi.fn().mockName('QuantityService.put')
    }
    quantityService.put.mockReturnValue(of({}))
    productService = {
      search: vi.fn().mockName('ProductService.search'),
      get: vi.fn().mockName('ProductService.get'),
      put: vi.fn().mockName('ProductService.put')
    }
    productService.put.mockReturnValue(of({}))
    orderHistoryService = {
      getAll: vi.fn().mockName('OrderHistoryService.getAll'),
      toggleDeliveryStatus: vi.fn().mockName('OrderHistoryService.toggleDeliveryStatus')
    }
    orderHistoryService.getAll.mockReturnValue(of([]))
    orderHistoryService.toggleDeliveryStatus.mockReturnValue(of({}))

    TestBed.configureTestingModule({
      imports: [
        RouterTestingModule,
        TranslateModule.forRoot(),
        MatTableModule,
        MatPaginatorModule,
        MatFormFieldModule,
        MatDividerModule,
        MatGridListModule,
        MatCardModule,
        MatIconModule,
        MatTooltipModule,
        MatSnackBarModule,
        AccountingComponent
      ],
      providers: [
        { provide: ProductService, useValue: productService },
        { provide: QuantityService, useValue: quantityService },
        { provide: OrderHistoryService, useValue: orderHistoryService },
        { provide: MatSnackBar, useValue: { open: vi.fn() } },
        { provide: ErrorHandler, useValue: errors },
        provideHttpClient(withInterceptorsFromDi()),
        provideHttpClientTesting()
      ]
    })
    await TestBed.compileComponents()
  })

  function renderInventory (products: Array<{ id: number, name: string, price: number }>, quantities: Array<{ id: number, ProductId: number, quantity: number }>): ComponentFixture<AccountingComponent> {
    productService.search.mockReturnValue(of(products))
    quantityService.getAll.mockReturnValue(of(quantities))
    const fixture = TestBed.createComponent(AccountingComponent)
    fixture.componentInstance.ngAfterViewInit()
    let thrown: unknown
    try {
      fixture.detectChanges()
    } catch (error) {
      thrown = error
    }
    expect(thrown).toBeUndefined()
    expect(errors.errors).toEqual([])
    return fixture
  }

  function quantityValues (fixture: ComponentFixture<AccountingComponent>): string[] {
    const inputs = fixture.nativeElement.querySelectorAll('.inventory-table input') as NodeListOf<HTMLInputElement>
    const values: string[] = []
    inputs.forEach((input, index) => {
      if (index % 2 === 1) {
        values.push(input.value)
      }
    })
    return values
  }

  it('renders a numeric quantity for every catalog product when each one has a stock row', () => {
    const fixture = renderInventory(
      [
        { id: 7, name: 'Apple Juice', price: 1.99 },
        { id: 8, name: 'Banana Juice', price: 2.49 }
      ],
      [
        { id: 70, ProductId: 7, quantity: 5 },
        { id: 80, ProductId: 8, quantity: 0 }
      ]
    )

    const inventory = fixture.nativeElement.querySelector('.inventory-table') as HTMLElement
    expect(inventory.textContent).toContain('Apple Juice')
    expect(inventory.textContent).toContain('Banana Juice')
    const values = quantityValues(fixture)
    expect(values).toHaveLength(2)
    for (const value of values) {
      expect(value).not.toBe('')
      expect(Number.isFinite(Number(value))).toBe(true)
    }
  })

  it('renders a numeric quantity for a catalog product that has no stock row', () => {
    const fixture = renderInventory(
      [
        { id: 41, name: 'Unstocked Juice', price: 3.5 },
        { id: 42, name: 'Stocked Juice', price: 4 }
      ],
      [
        { id: 90, ProductId: 42, quantity: 6 }
      ]
    )

    const inventory = fixture.nativeElement.querySelector('.inventory-table') as HTMLElement
    expect(inventory.textContent).toContain('Unstocked Juice')
    expect(inventory.textContent).toContain('Stocked Juice')

    const values = quantityValues(fixture)
    expect(values).toHaveLength(2)
    for (const value of values) {
      expect(value).not.toBe('')
      expect(Number.isFinite(Number(value))).toBe(true)
    }

    const buttons = inventory.querySelectorAll('button')
    expect(buttons.length).toBe(4)
    expect(() => {
      (buttons[1] as HTMLButtonElement).click()
    }).not.toThrow()
    expect(() => {
      (buttons[3] as HTMLButtonElement).click()
    }).not.toThrow()
  })
})
