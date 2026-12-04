export function isDeterministicCritical(detectorSource: string, severity: string): boolean {
  return detectorSource === 'DETERMINISTIC' && severity === 'CRITICAL';
}
