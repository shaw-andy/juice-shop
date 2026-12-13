import type { Params } from '@angular/router'

import { DEFAULT_FILTER_SETTING, type FilterSetting, type SolvedStatus } from './FilterSetting'

const SOLVED_STATUSES: readonly SolvedStatus[] = ['solved', 'unsolved', 'partially-solved']

// Angular parses a repeated query parameter (?a=1&a=2) into an array, so values from the URL are not guaranteed to be strings
function firstString (value: unknown): string | undefined {
  const candidate = Array.isArray(value) ? value[0] : value
  return typeof candidate === 'string' ? candidate : undefined
}

export function fromQueryParams (queryParams: Readonly<Params>): FilterSetting {
  const filterSetting: FilterSetting = { ...structuredClone(DEFAULT_FILTER_SETTING) }
  const searchQuery = firstString(queryParams.searchQuery)
  if (searchQuery) {
    filterSetting.searchQuery = searchQuery
  }
  const difficulties = firstString(queryParams.difficulties)
  if (difficulties) {
    filterSetting.difficulties = difficulties
      .split(',')
      .map((difficulty) => parseInt(difficulty, 10))
      .filter((difficulty) => !isNaN(difficulty)) as FilterSetting['difficulties']
  }
  const tags = firstString(queryParams.tags)
  if (tags) {
    filterSetting.tags = tags.split(',')
  }
  const status = firstString(queryParams.status)
  if (status && (SOLVED_STATUSES as readonly string[]).includes(status)) {
    filterSetting.status = status as SolvedStatus
  }
  const categories = firstString(queryParams.categories)
  if (categories) {
    filterSetting.categories = categories.split(',')
  }
  const showDisabledChallenges = firstString(queryParams.showDisabledChallenges)
  if (showDisabledChallenges !== undefined) {
    filterSetting.showDisabledChallenges = showDisabledChallenges === 'true'
  }

  return filterSetting
}

export function toQueryParams (filterSetting: Readonly<FilterSetting>): Params {
  return {
    searchQuery: filterSetting.searchQuery ?? undefined,
    difficulties: filterSetting.difficulties.join(',') || undefined,
    status: filterSetting.status ?? undefined,
    tags: filterSetting.tags.join(',') || undefined,
    categories: filterSetting.categories.join(',') || undefined,
    showDisabledChallenges: !filterSetting.showDisabledChallenges ? 'false' : undefined
  }
}
