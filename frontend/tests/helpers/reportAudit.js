import { readFileSync } from 'node:fs'

export const responses = JSON.parse(readFileSync(new URL('../fixtures/reportResponses.json', import.meta.url), 'utf8'))

// Several report sections are projections of one shared response.
export function fixtureFor(item) {
  if (item.tab === 'threat-hunting') return responses['threat-hunting:scripts']
  if (['general:registration', 'general:tls', 'network:base'].includes(item.key)) return responses['general:domain']
  if (['server-side:redirects', 'server-side:policies', 'server-side:information'].includes(item.key)) return responses['server-side:headers']
  if (item.tab === 'client-side' && item.id !== 'resource-intelligence') return responses['client-side:html']
  return responses[item.key]
}
export const unpack = envelope => ({ ...envelope.data, api: Object.fromEntries(Object.entries(envelope).filter(([key]) => key !== 'data')) })
