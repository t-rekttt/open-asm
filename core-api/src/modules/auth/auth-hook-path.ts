/**
 * A hook path matches its endpoint exactly, or, ending in `/*`, every
 * endpoint under that prefix (`/admin/*` covers `/admin/set-role`...).
 */
export function matchesHookPath(hookPath: string, path: string): boolean {
  if (hookPath.endsWith('/*')) {
    return path.startsWith(hookPath.slice(0, -1));
  }
  return hookPath === path;
}
