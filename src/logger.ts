type Level = 'INFO' | 'WARN' | 'ERROR';

function write(level: Level, message: string, context?: Record<string, unknown>): void {
  // One JSON object per line. Never pass device codes, user codes or tokens as context.
  console.log(JSON.stringify({ level, message, ...context }));
}

export const logger = {
  info: (message: string, context?: Record<string, unknown>) => write('INFO', message, context),
  warn: (message: string, context?: Record<string, unknown>) => write('WARN', message, context),
  error: (message: string, context?: Record<string, unknown>) => write('ERROR', message, context),
};
