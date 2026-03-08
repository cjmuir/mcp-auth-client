/**
 * React hook for MCP auth clients.
 *
 * Subscribes to the client's auth events and surfaces them as React state,
 * so components can render auth UI (redirect prompts, DaVinci collector forms)
 * without managing event listeners manually.
 *
 * @example — DaVinci form in a chat window
 * ```tsx
 * const state = useAuthMCPClient(davinciClient);
 *
 * if (state.status === 'auth:collectors') {
 *   return <DaVinciForm collectors={state.collectors} onSubmit={davinciClient.submitStep} />;
 * }
 * if (state.status === 'auth:redirect') {
 *   return <a href={state.authorizationUrl}>Log in to continue</a>;
 * }
 * ```
 */

import { useEffect, useRef, useState } from 'react';
import type { MCPAuthClientBase } from '../base.js';
import type { AuthRedirectEvent, AuthCollectorsEvent, AuthCompleteEvent } from '../types.js';

export type AuthClientState =
  | { status: 'idle' }
  | { status: 'authenticating' }
  | { status: 'auth:redirect'; authorizationUrl: string; state: string }
  | { status: 'auth:collectors'; collectors: unknown[]; step: number }
  | { status: 'authenticated'; scope?: string }
  | { status: 'error'; error: Error };

/**
 * Subscribe to a PKCEMCPClient or DaVinciMCPClient and get auth state as React state.
 *
 * The client instance should be stable (created outside the component or in a
 * ref / context) to avoid re-subscribing on every render.
 */
export function useAuthMCPClient(client: MCPAuthClientBase): AuthClientState {
  const [state, setState] = useState<AuthClientState>({ status: 'idle' });
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;

    const set = (next: AuthClientState): void => {
      if (mountedRef.current) setState(next);
    };

    const onStart = (): void => {
      set({ status: 'authenticating' });
    };

    const onRedirect = (event: AuthRedirectEvent): void => {
      set({ status: 'auth:redirect', authorizationUrl: event.authorizationUrl, state: event.state });
    };

    const onCollectors = (event: AuthCollectorsEvent): void => {
      set({ status: 'auth:collectors', collectors: event.collectors, step: event.step });
    };

    const onComplete = (event: AuthCompleteEvent): void => {
      set({ status: 'authenticated', scope: event.scope });
    };

    client.on('auth:start', onStart);
    client.on('auth:redirect', onRedirect);
    client.on('auth:collectors', onCollectors);
    client.on('auth:complete', onComplete);

    return () => {
      mountedRef.current = false;
      client.off('auth:start', onStart);
      client.off('auth:redirect', onRedirect);
      client.off('auth:collectors', onCollectors);
      client.off('auth:complete', onComplete);
    };
  }, [client]);

  return state;
}
