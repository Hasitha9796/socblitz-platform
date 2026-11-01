/*
 * gRPC client for the Digital Forensics server API.
 *
 * Auth is mutual TLS with the certificate/key from an "API client config"
 * that the Digital Forensics server generates:
 *   velociraptor --config server.config.yaml config api_client \
 *       --name socblitz-dashboard --role administrator api.config.yaml
 * That YAML carries ca_certificate, client_cert, client_private_key and
 * api_connection_string, and is the only thing this plugin needs. The TLS
 * SNI/hostname must be overridden to "VelociraptorServer" — the server's API
 * certificate is issued for that fixed name, not for its DNS name.
 */
import * as fs from 'fs';
import * as path from 'path';
import * as grpc from '@grpc/grpc-js';
import * as protoLoader from '@grpc/proto-loader';
import * as yaml from 'js-yaml';
import type { Logger } from '../../../../src/core/server';
import type { QueryResult } from '../../common';

export interface ApiClientConfig {
  ca_certificate: string;
  client_cert: string;
  client_private_key: string;
  api_connection_string: string;
  name?: string;
}

export interface QueryOptions {
  env?: Record<string, string>;
  maxRows?: number;
  timeoutSeconds?: number;
  orgId?: string;
}

export class VelociraptorError extends Error {
  constructor(message: string, public readonly statusCode = 502) {
    super(message);
    this.name = 'VelociraptorError';
  }
}

export class VelociraptorClient {
  private stub: any | null = null;
  private stubForPath: string | null = null;
  private stubMtime = 0;

  constructor(
    private readonly apiConfigPath: string,
    private readonly defaultOrgId: string,
    private readonly defaultTimeout: number,
    private readonly logger: Logger
  ) {}

  get configPath() {
    return this.apiConfigPath;
  }

  isConfigured(): boolean {
    try {
      return fs.statSync(this.apiConfigPath).isFile();
    } catch {
      return false;
    }
  }

  readConfig(): ApiClientConfig {
    let raw: string;
    try {
      raw = fs.readFileSync(this.apiConfigPath, 'utf8');
    } catch (e: any) {
      throw new VelociraptorError(
        `Digital Forensics API config not readable at ${this.apiConfigPath}: ${e.message}`,
        503
      );
    }
    const cfg = yaml.load(raw) as Partial<ApiClientConfig> | undefined;
    for (const k of ['ca_certificate', 'client_cert', 'client_private_key', 'api_connection_string']) {
      if (!cfg || typeof (cfg as any)[k] !== 'string' || !(cfg as any)[k]) {
        throw new VelociraptorError(`${this.apiConfigPath} is missing "${k}"`, 503);
      }
    }
    return cfg as ApiClientConfig;
  }

  endpoint(): string | undefined {
    try {
      return this.readConfig().api_connection_string;
    } catch {
      return undefined;
    }
  }

  /** (Re)build the stub when the config file appears or changes on disk. */
  private getStub(): any {
    const mtime = fs.statSync(this.apiConfigPath).mtimeMs;
    if (this.stub && this.stubForPath === this.apiConfigPath && this.stubMtime === mtime) {
      return this.stub;
    }
    const cfg = this.readConfig();
    const def = protoLoader.loadSync(path.join(__dirname, 'api.proto'), {
      keepCase: true,
      longs: Number,
      enums: String,
      defaults: true,
      oneofs: true,
    });
    const pkg: any = grpc.loadPackageDefinition(def);
    const creds = grpc.credentials.createSsl(
      Buffer.from(cfg.ca_certificate),
      Buffer.from(cfg.client_private_key),
      Buffer.from(cfg.client_cert)
    );
    if (this.stub) {
      try {
        this.stub.close();
      } catch {
        /* ignore */
      }
    }
    this.stub = new pkg.proto.API(cfg.api_connection_string, creds, {
      'grpc.ssl_target_name_override': 'VelociraptorServer',
      'grpc.default_authority': 'VelociraptorServer',
      'grpc.max_receive_message_length': 64 * 1024 * 1024,
      'grpc.keepalive_time_ms': 30000,
    });
    this.stubForPath = this.apiConfigPath;
    this.stubMtime = mtime;
    this.logger.info(`Digital Forensics API client ready for ${cfg.api_connection_string}`);
    return this.stub;
  }

  /**
   * Run one VQL query and collect every row the server streams back.
   * Digital Forensics sends rows either as a JSON array (Response) or as JSONL
   * (JSONLResponse) depending on version — both are handled.
   */
  query(vql: string, opts: QueryOptions = {}): Promise<QueryResult> {
    let stub: any;
    try {
      stub = this.getStub();
    } catch (e: any) {
      return Promise.reject(e instanceof VelociraptorError ? e : new VelociraptorError(e.message, 503));
    }
    const timeout = opts.timeoutSeconds ?? this.defaultTimeout;
    const env = Object.entries(opts.env ?? {}).map(([key, value]) => ({ key, value: String(value) }));
    const request = {
      Query: [{ Name: 'socblitz-forensics', VQL: vql }],
      env,
      max_row: opts.maxRows ?? 1000,
      max_wait: 10,
      timeout,
      org_id: opts.orgId ?? this.defaultOrgId,
    };

    return new Promise<QueryResult>((resolve, reject) => {
      const rows: Array<Record<string, unknown>> = [];
      let columns: string[] = [];
      const logs: string[] = [];
      const deadline = new Date(Date.now() + (timeout + 5) * 1000);
      const call = stub.Query(request, { deadline });

      call.on('data', (msg: any) => {
        if (msg.Columns && msg.Columns.length && !columns.length) columns = msg.Columns;
        // Keep the log for real messages (errors, artifact warnings); drop
        // the per-chunk progress chatter every query emits.
        if (msg.log && !/^(Starting query execution|Time \d+: .*Sending response part|Query Stats:)/.test(String(msg.log).trim())) {
          logs.push(String(msg.log).trim());
        }
        try {
          if (msg.JSONLResponse) {
            for (const line of String(msg.JSONLResponse).split('\n')) {
              if (line.trim()) rows.push(JSON.parse(line));
            }
          } else if (msg.Response && msg.Response !== '[]') {
            const parsed = JSON.parse(msg.Response);
            if (Array.isArray(parsed)) rows.push(...parsed);
          }
        } catch (e: any) {
          this.logger.warn(`Could not parse a Digital Forensics response chunk: ${e.message}`);
        }
      });
      call.on('error', (err: grpc.ServiceError) => {
        reject(new VelociraptorError(describeGrpcError(err), grpcStatusToHttp(err.code)));
      });
      call.on('end', () => {
        if (!columns.length && rows.length) columns = Object.keys(rows[0]);
        resolve({ columns, rows, total: rows.length, log: logs.join('\n') || undefined });
      });
    });
  }

  close() {
    if (this.stub) {
      try {
        this.stub.close();
      } catch {
        /* ignore */
      }
      this.stub = null;
    }
  }
}

function describeGrpcError(err: grpc.ServiceError): string {
  const detail = err.details || err.message || 'unknown gRPC error';
  switch (err.code) {
    case grpc.status.UNAVAILABLE:
      return `Digital Forensics API unreachable: ${detail}`;
    case grpc.status.UNAUTHENTICATED:
    case grpc.status.PERMISSION_DENIED:
      return `Digital Forensics rejected the API client certificate or its role: ${detail}`;
    case grpc.status.DEADLINE_EXCEEDED:
      return `Digital Forensics query timed out: ${detail}`;
    default:
      return `Digital Forensics error (${grpc.status[err.code] ?? err.code}): ${detail}`;
  }
}

function grpcStatusToHttp(code: grpc.status): number {
  switch (code) {
    case grpc.status.UNAVAILABLE:
      return 503;
    case grpc.status.UNAUTHENTICATED:
      return 401;
    case grpc.status.PERMISSION_DENIED:
      return 403;
    case grpc.status.NOT_FOUND:
      return 404;
    case grpc.status.INVALID_ARGUMENT:
      return 400;
    case grpc.status.DEADLINE_EXCEEDED:
      return 504;
    default:
      return 502;
  }
}
