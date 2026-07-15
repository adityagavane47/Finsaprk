/**
 * src/hooks/useSessionForensic.ts — Fetch + cache session forensic reports
 */

import { useCallback, useState } from "react";

interface SessionForensicState {
  data: Record<string, unknown> | null;
  loading: boolean;
  error: string | null;
  sessionId: string | null;
}

export function useSessionForensic() {
  const [state, setState] = useState<SessionForensicState>({
    data: null, loading: false, error: null, sessionId: null,
  });

  const fetch_ = useCallback(async (sessionId: string) => {
    setState(s => ({ ...s, loading: true, error: null, sessionId }));
    try {
      const res = await fetch(`/api/forensic/session/${encodeURIComponent(sessionId)}`);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      setState({ data, loading: false, error: null, sessionId });
    } catch (e) {
      setState(s => ({ ...s, loading: false, error: String(e) }));
    }
  }, []);

  const clear = useCallback(() => {
    setState({ data: null, loading: false, error: null, sessionId: null });
  }, []);

  return { ...state, fetchForensic: fetch_, clearForensic: clear };
}
