import createClient from 'openapi-fetch'
import type { components, paths } from './schema'

export type Company = components['schemas']['Company']
export type CompaniesResponse = components['schemas']['CompaniesResponse']

export const api = createClient<paths>()
