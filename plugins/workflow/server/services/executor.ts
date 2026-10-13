/*
 * Runs a workflow. Runs can pause (approval, wait) and resume much later,
 * possibly after a dashboard restart, so execution is a deterministic REPLAY:
 * advance() walks the step tree from the top every time, re-using the stored
 * result of every finished step (its output and the branch it took) and only
 * executing the first step without a final result. Step ids are unique per
 * workflow, and a run executes the steps snapshot taken when it started.
 */
import type { Logger } from '../../../../src/core/server';
import type { Run, Step, StepResult, StepStatus } from '../../common';
import { RUN_FINAL, STEP_SPEC } from '../../common';
import { executeAction, ExecEnv } from './actions';
import { Ctx, renderDeep, renderText, testRule } from './template';
import { INDEX, Store } from './store';

type Flow = 'continue' | 'pause' | 'stop' | 'fail';
const FINAL_STEP: StepStatus[] = ['success', 'failed', 'skipped', 'simulated', 'approved', 'rejected'];

export interface ExecutorDeps {
  store: Store;
  logger: Logger;
  /** Build the execution environment (settings, clients, budget) for a run. */
  env(run: Run): Promise<ExecEnv>;
  onFinished?(run: Run): Promise<void>;
}

export class Executor {
  private readonly busy = new Set<string>();

  constructor(private readonly deps: ExecutorDeps) {}

  /** Advance a run as far as it can go. Safe to call concurrently (per-run lock). */
  async advance(runId: string): Promise<Run | undefined> {
    if (this.busy.has(runId)) return undefined;
    this.busy.add(runId);
    try {
      const run = await this.deps.store.get<Run>(INDEX.runs, runId);
      if (!run || RUN_FINAL.includes(run.status)) return run;
      const env = await this.deps.env(run);
      if (env.settings.paused && run.trigger.kind !== 'test') {
        return run; // kill switch: parked runs stay parked
      }
      run.status = 'running';
      run.pending = undefined;
      run.resume_at = undefined;
      const ctx = this.context(run);
      let flow: Flow;
      try {
        flow = await this.execList(run.steps_snapshot, run, ctx, env);
      } catch (e: any) {
        run.error = e?.message ?? String(e);
        flow = 'fail';
      }
      const now = new Date().toISOString();
      if (flow === 'pause') {
        run.status = run.pending ? 'awaiting_approval' : 'waiting';
      } else if (flow === 'fail') {
        run.status = 'failed';
        run.finished_at = now;
      } else {
        run.status = 'success';
        run.finished_at = now;
        run.outcome = run.outcome ?? (run.actions_live ? 'contained' : run.actions_simulated ? 'simulated' : 'completed');
      }
      run.updated_at = now;
      await this.deps.store.put(INDEX.runs, run);
      if (RUN_FINAL.includes(run.status) && this.deps.onFinished) await this.deps.onFinished(run).catch(() => undefined);
      return run;
    } finally {
      this.busy.delete(runId);
    }
  }

  private context(run: Run): Ctx {
    const ctx: Ctx = {
      alert: run.alert ?? {},
      workflow: { id: run.workflow_id, name: run.workflow_name },
      run: { id: run.id, mode: run.containment, started_at: run.started_at },
      steps: {},
      vars: run.vars ?? {},
      case: run.case ?? {},
      now: new Date().toISOString(),
    };
    return ctx;
  }

  private record(run: Run, res: StepResult) {
    const i = run.results.findIndex((r) => r.step_id === res.step_id);
    if (i >= 0) run.results[i] = res;
    else run.results.push(res);
  }

  private async checkpoint(run: Run) {
    run.updated_at = new Date().toISOString();
    await this.deps.store.put(INDEX.runs, run, false);
  }

  private async execList(steps: Step[], run: Run, ctx: Ctx, env: ExecEnv): Promise<Flow> {
    for (const step of steps) {
      const flow = await this.execStep(step, run, ctx, env);
      if (flow !== 'continue') return flow;
    }
    return 'continue';
  }

  private async execStep(step: Step, run: Run, ctx: Ctx, env: ExecEnv): Promise<Flow> {
    const spec = STEP_SPEC[step.type];
    const name = step.name || spec?.label || step.type;
    const prev = run.results.find((r) => r.step_id === step.id);

    // ---- replay a finished step
    if (prev && FINAL_STEP.includes(prev.status)) {
      ctx.steps[step.id] = { ...(prev.output ?? {}), status: prev.status, summary: prev.summary };
      if (step.type === 'stop') return 'stop';
      if (prev.branch) return this.execList((prev.branch === 'then' ? step.then : step.else) ?? [], run, ctx, env);
      if (prev.status === 'failed' && !step.continue_on_error) return 'fail';
      return 'continue';
    }

    const started = prev?.started_at ?? new Date().toISOString();
    const finish = (status: StepStatus, summary: string, extra: Partial<StepResult> = {}): StepResult => {
      const res: StepResult = { step_id: step.id, type: step.type, name, status, started_at: started, finished_at: new Date().toISOString(), summary, ...extra };
      this.record(run, res);
      ctx.steps[step.id] = { ...(res.output ?? {}), status, summary };
      return res;
    };

    switch (step.type) {
      case 'condition': {
        const rules: any[] = Array.isArray(step.params?.rules) ? step.params.rules : [];
        const tests = rules.map((r) => ({ r, ...testRule(r, ctx) }));
        const result = tests.length === 0 ? true : step.params?.match === 'any' ? tests.some((t) => t.ok) : tests.every((t) => t.ok);
        const detail = tests.map((t) => `"${t.left}" ${t.r.op} ${t.right !== '' ? `"${t.right}"` : ''} → ${t.ok ? 'yes' : 'no'}`).join('; ');
        finish('success', `${result ? 'Yes' : 'No'} — ${detail || 'no conditions'}`, { branch: result ? 'then' : 'else', output: { result } });
        await this.checkpoint(run);
        return this.execList((result ? step.then : step.else) ?? [], run, ctx, env);
      }

      case 'approval': {
        const decision = run.decisions?.[step.id];
        if (!decision) {
          const p = renderDeep(step.params ?? {}, ctx);
          const timeoutMin = Math.max(1, Math.min(7 * 24 * 60, Number(p.timeout_min) || 30));
          const expires = prev?.output?.expires_at ?? new Date(Date.now() + timeoutMin * 60000).toISOString();
          if (Date.parse(expires) > Date.now()) {
            const message = renderText(step.params?.message ?? '', ctx);
            if (!prev) {
              this.record(run, { step_id: step.id, type: step.type, name, status: 'awaiting_approval', started_at: started, summary: `Waiting for approval (times out ${new Date(expires).toISOString()})`, output: { expires_at: expires } });
              await env.audit('approval_requested', `Approval needed: ${message}`, { step: step.id });
            }
            run.pending = { step_id: step.id, message, requested_at: started, expires_at: expires, on_timeout: p.on_timeout === 'approve' ? 'approve' : 'reject' };
            return 'pause';
          }
          // timed out
          const approved = (step.params?.on_timeout ?? 'reject') === 'approve';
          run.decisions = { ...(run.decisions ?? {}), [step.id]: { decision: approved ? 'approved' : 'rejected', by: 'timeout', at: new Date().toISOString(), timeout: true } };
          await env.audit('approval_timeout', `Approval timed out → ${approved ? 'approved' : 'rejected'} (${step.id})`, { step: step.id });
        }
        const d = run.decisions![step.id];
        const approved = d.decision === 'approved';
        finish(approved ? 'approved' : 'rejected', `${approved ? 'Approved' : 'Rejected'} by ${d.by}${d.timeout ? ' (timeout)' : ''}${d.comment ? ` — ${d.comment}` : ''}`, {
          branch: approved ? 'then' : 'else',
          output: { decision: d.timeout ? `${d.decision} (timeout)` : d.decision, decided_by: d.by, comment: d.comment ?? '' },
        });
        await this.checkpoint(run);
        return this.execList((approved ? step.then : step.else) ?? [], run, ctx, env);
      }

      case 'wait': {
        const until = prev?.output?.until ?? new Date(Date.now() + Math.max(1, Math.min(86400, Number(step.params?.seconds) || 60)) * 1000).toISOString();
        if (Date.parse(until) > Date.now()) {
          if (!prev) this.record(run, { step_id: step.id, type: step.type, name, status: 'waiting', started_at: started, summary: `Waiting until ${until}`, output: { until } });
          run.resume_at = until;
          return 'pause';
        }
        finish('success', `Waited until ${until}`, { output: { until } });
        return 'continue';
      }

      case 'set': {
        const key = String(step.params?.name ?? '').trim();
        const value = renderDeep(step.params?.value, ctx);
        if (key) { run.vars = { ...(run.vars ?? {}), [key]: value }; ctx.vars = run.vars; }
        finish('success', `vars.${key} = ${typeof value === 'object' ? JSON.stringify(value) : value}`, { output: { value } });
        return 'continue';
      }

      case 'stop': {
        const p = renderDeep(step.params ?? {}, ctx);
        run.outcome = p.outcome || 'resolved';
        finish('success', `Run ended: ${run.outcome}${p.reason ? ` — ${p.reason}` : ''}`);
        return 'stop';
      }

      default: {
        const params = renderDeep(step.params ?? {}, ctx);
        const outcome = await executeAction(step, params, env);
        if (spec?.effect === 'contain') {
          if (outcome.status === 'simulated') run.actions_simulated = (run.actions_simulated ?? 0) + 1;
          if (outcome.status === 'success') run.actions_live = (run.actions_live ?? 0) + 1;
          if ((outcome.status === 'simulated' || outcome.status === 'success') && !run.contained_at && step.type !== 'contain.collect_triage') {
            run.contained_at = new Date().toISOString();
          }
        }
        ctx.case = run.case ?? {};
        finish(outcome.status, outcome.summary, { output: outcome.output, error: outcome.error });
        await this.checkpoint(run);
        if (outcome.status === 'failed' && !step.continue_on_error) {
          run.error = `${name}: ${outcome.error ?? outcome.summary}`;
          return 'fail';
        }
        return 'continue';
      }
    }
  }
}
