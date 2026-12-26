import type { Translator } from '@/i18n';
import { useMutation } from '@tanstack/react-query';
import { useEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { BrainCircuit } from 'lucide-react';
import { Badge, Button, Spinner, toast } from '@/components/ui';
import { analyzeLogReferenceStream } from '../../api/client';
import AIAnalysisMeta, { AIAnalysisSummary, AIReasoningSummary } from '../../components/AIAnalysisMeta';
import SafeMarkdown from '../../components/SafeMarkdown';
import type { AIAssistantTraceEvent, AttackAnalysis } from '../../types/api';

export default function LogAnalysis({ reference }: { reference: string }) {
  const { t, i18n } = useTranslation();
  const abortRef = useRef<AbortController | null>(null);
  const [analysisTrace, setAnalysisTrace] = useState<AIAssistantTraceEvent[]>([]);
  const [streamReasoning, setStreamReasoning] = useState('');
  const [streamContent, setStreamContent] = useState('');

  const analysisMutation = useMutation({
    mutationFn: async () => {
      abortRef.current?.abort();
      const controller = new AbortController();
      abortRef.current = controller;
      setAnalysisTrace([]);
      setStreamReasoning('');
      setStreamContent('');
      return analyzeLogReferenceStream(reference, i18n?.language, (trace) => {
        setAnalysisTrace((items) => [...items.slice(-40), trace]);
        if (trace.type === 'reasoning_delta') {
          setStreamReasoning((value) => appendStreamText(value, trace.message));
        }
        if (trace.type === 'content_delta') {
          setStreamContent((value) => appendStreamText(value, trace.message));
        }
      }, controller.signal);
    },
    onError: (mutationError) => toast.error(mutationError.message),
  });
  const analysis = analysisMutation.data;

  useEffect(() => () => {
    abortRef.current?.abort();
  }, []);

  return (
    <section className="record-surface record-analysis" aria-label={t('ai.eventAnalysis')}>
      <div className="record-heading">
        <h2><BrainCircuit size={17} aria-hidden="true" />{t('ai.eventAnalysis')}</h2>
        {analysis && <Badge variant={riskBadgeVariant(analysis.risk)}>{displayRisk(analysis.risk, t)}</Badge>}
        <Button
          size="sm"
          loading={analysisMutation.isPending}
          onClick={() => analysisMutation.mutate()}
        >
          {analysis ? t('ai.reanalyze') : t('ai.run')}
        </Button>
      </div>
      <AnalysisLiveTrace
        pending={analysisMutation.isPending}
        trace={analysisTrace}
        reasoning={streamReasoning}
        content={streamContent}
      />
      {analysis && <AnalysisResult analysis={analysis} />}
    </section>
  );
}

function AnalysisLiveTrace({
  pending,
  trace,
  reasoning,
  content,
}: {
  pending: boolean;
  trace: AIAssistantTraceEvent[];
  reasoning: string;
  content: string;
}) {
  const { t } = useTranslation();
  if (!pending && trace.length === 0 && !reasoning && !content) {
    return null;
  }
  const visibleTrace = formatAnalysisTraceEvents(trace, t)
    .filter((item): item is string => Boolean(item))
    .slice(-5);
  return (
    <div className="analysis-live-trace">
      <div>
        <strong>{pending ? t('ai.thinking') : t('ai.analysisTrace')}</strong>
        {pending && <Spinner className="size-3.5" />}
      </div>
      {reasoning && (
        <section>
          <span>{t('ai.liveReasoning')}</span>
          <SafeMarkdown text={reasoning} />
        </section>
      )}
      {content && (
        <section>
          <span>{t('ai.streamingAnswer')}</span>
          <SafeMarkdown text={content} />
        </section>
      )}
      {visibleTrace.length > 0 && (
        <ul>
          {visibleTrace.map((item, index) => (
            <li key={`${index}-${hashKey(item)}`}>
              <span>{item}</span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

function formatAnalysisTraceEvents(trace: AIAssistantTraceEvent[], t: Translator) {
  const toolDeltaCounts = new Map<string, number>();
  return trace.map((event) => {
    if (event.type === 'tool_call_delta') {
      const tool = event.tool_name || t('common.unknown');
      const chunks = (toolDeltaCounts.get(tool) ?? 0) + 1;
      toolDeltaCounts.set(tool, chunks);
      return t('ai.toolDeltaLive', { tool, chunks });
    }
    return formatAnalysisTraceEvent(event, t);
  });
}

function formatAnalysisTraceEvent(event: AIAssistantTraceEvent, t: Translator) {
  switch (event.type) {
    case 'heartbeat':
    case 'reasoning_delta':
    case 'content_delta':
      return '';
    case 'stream_open':
      return event.message || t('ai.streamConnected');
    case 'provider_response_start':
      return event.message || t('ai.providerStarted');
    case 'provider_first_event_slow':
    case 'provider_waiting_progress':
      return event.message || t('ai.providerSlow');
    case 'tool_error':
    case 'planning_error':
    case 'final_error':
      return event.error || event.message || t('ai.providerSlow');
    default:
      return event.message || '';
  }
}

function AnalysisResult({ analysis }: { analysis: AttackAnalysis }) {
  const { t } = useTranslation();
  return (
    <div className="analysis-result">
      <AIAnalysisSummary analysis={analysis} />
      <AIAnalysisMeta analysis={analysis} />
      <AIReasoningSummary analysis={analysis} />
      <div>
        <strong>{t('ai.evidence')}</strong>
        {(analysis.evidence ?? []).length > 0
          ? analysis.evidence.map((item, index) => <span key={`${index}-${hashKey(item)}`}>{item}</span>)
          : <span>-</span>}
      </div>
      <div>
        <strong>{t('ai.actions')}</strong>
        {(analysis.recommended_actions ?? []).length > 0
          ? analysis.recommended_actions.map((item, index) => <span key={`${index}-${hashKey(item)}`}>{item}</span>)
          : <span>-</span>}
      </div>
    </div>
  );
}

function appendStreamText(current: string, delta: string) {
  if (!delta) {
    return current;
  }
  if (!current) {
    return delta;
  }
  if (/^\s/.test(delta) || /\s$/.test(current)) {
    return `${current}${delta}`;
  }
  const last = current[current.length - 1] ?? '';
  const first = delta[0] ?? '';
  const needsSpace = /[A-Za-z0-9)]/.test(last) && /[A-Za-z0-9([]/.test(first);
  return `${current}${needsSpace ? ' ' : ''}${delta}`;
}

function hashKey(value: string) {
  let hash = 0;
  for (let i = 0; i < value.length; i += 1) {
    hash = ((hash << 5) - hash + value.charCodeAt(i)) | 0;
  }
  return (hash >>> 0).toString(36);
}

function riskBadgeVariant(risk: string): 'destructive' | 'warning' | 'success' {
  switch (risk) {
    case 'critical':
    case 'high':
      return 'destructive';
    case 'medium':
      return 'warning';
    default:
      return 'success';
  }
}

function displayRisk(risk: string, t: (key: string) => string) {
  switch (risk) {
    case 'critical':
      return t('rules.critical');
    case 'high':
      return t('rules.high');
    case 'medium':
      return t('rules.medium');
    case 'low':
      return t('rules.low');
    default:
      return risk || '-';
  }
}
