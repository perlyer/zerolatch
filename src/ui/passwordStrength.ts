export function evaluatePasswordStrength(pw: string): 0 | 1 | 2 | 3 {
  if (!pw) return 0;
  let score = 0;
  if (pw.length >= 8) score++;
  if (pw.length >= 12 && (/[A-Z]/.test(pw) || /[0-9]/.test(pw))) score++;
  if (pw.length >= 14 && /[^A-Za-z0-9]/.test(pw)) score++;
  return Math.max(1, score) as 1 | 2 | 3;
}
