import { createContext, useContext } from 'react'

export const NetworkInventoryContext = createContext(null)

export function useNetworkInventory() {
  const inventory = useContext(NetworkInventoryContext)

  if (!inventory) {
    throw new Error('useNetworkInventory requires NetworkInventoryProvider')
  }

  return inventory
}
