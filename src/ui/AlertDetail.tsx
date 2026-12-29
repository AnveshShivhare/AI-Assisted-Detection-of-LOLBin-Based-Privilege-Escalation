import { useState, type ReactNode } from 'react';
import type { AlertDossier } from '../siem/dossiers';
import { EventFactsList, SessionChain, TriageCard, Why } from './Evidence';
import { Card, CopyButton, Segmented } from './parts';
import { WindowPanel } from './Window';

export function AlertDetail({ dossier, link }: { dossier: AlertDossier; link?: ReactNode }) {
  const { alert, window, session, z_scores } = dossier;
  const [tab, setTab] = useState<'evidence' | 'json'>('evidence');
  const json = JSON.stringify(alert, null, 2);
  return (
    <Card
      title="Alert"
      aside={
        <div className="row">
          {link}
          <Segmented
            label="Alert view"
            value={tab}
            onChange={setTab}
            options={[
              { value: 'evidence', label: 'Evidence' },
              { value: 'json', label: 'JSON sent to SIEM' },
            ]}
          />
        </div>
      }
    >
      {tab === 'json' ? (
        <>
          <CopyButton text={json} />
          <pre className="code">{json}</pre>
        </>
      ) : (
        <>
          <EventFactsList event={alert.event} session={alert.session_id} />
          <WindowPanel
            view={window}
            alone={window.alone[alert.detection.detector]}
            withWindow={alert.detection.anomaly_score}
            threshold={alert.detection.threshold}
          />
          <TriageCard outcome={{ result: alert.triage, trace: alert.triage_trace }} />
          <h3>Session so far</h3>
          <p className="muted small">The 3-command window is marked in blue, ending at the red command.</p>
          <SessionChain steps={session} window={window.steps} />
          <h3>Why it stands out</h3>
          <Why features={z_scores} cues={alert.event.exec_cues} />
          <h3>Suggested next steps</h3>
          <ul className="steps">
            {alert.recommended_action.steps.map((s) => (
              <li key={s}>{s}</li>
            ))}
          </ul>
          <p className="muted small">Advice only. This system never acts on a host.</p>
        </>
      )}
    </Card>
  );
}
