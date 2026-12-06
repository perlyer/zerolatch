import { createContext, useContext } from 'react';

const ShadowPortalContext = createContext<HTMLElement | null>(null);

export const ShadowPortalProvider = ShadowPortalContext.Provider;

export function useShadowPortalContainer(): HTMLElement | null {
  return useContext(ShadowPortalContext);
}
