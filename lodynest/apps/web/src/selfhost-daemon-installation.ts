/**
 * Zero-upstream-edit replacement for `Lody/packages/components/src/lib/daemon-installation.ts`.
 *
 * Ensures remote machine pairing & CLI onboarding commands in LodyNest always
 * reference `lodynest` and the user's own self-hosted LodyNest hub rather than
 * hardcoding the upstream hosted install script URL.
 */

const shQuote = (value: string) => "'" + value.replaceAll("'", "'\"'\"'") + "'";
const psQuote = (value: string) => "'" + value.replaceAll("'", "''") + "'";

export const LODYNEST_SERVER_QUICKSTART_COMMAND =
  'lodynest server init --public-ip <YOUR_SERVER_IP_OR_DOMAIN>\nlodynest server start';

export function shouldShowLodyNestLocalInterconnectGuide(input: {
  isLocalPlatform: boolean;
  createError?: string | null;
}): boolean {
  return input.isLocalPlatform;
}

export function buildDaemonInstallCommands(
  options: {
    auth?: string;
    /** Encoded encrypted-workspace pairing command payload; excludes `auth`. */
    e2eeOffer?: string;
    channel?: string;
    baseUrl?: string;
  } = {}
): { command: string; windowsCommand: string } {
  if (options.auth !== undefined && (!options.auth || /[\x00-\x1f\x7f]/.test(options.auth))) {
    throw new Error('Invalid machine pairing credential');
  }
  if (
    options.e2eeOffer !== undefined &&
    (options.auth !== undefined || !/^[A-Za-z0-9_-]{1,32768}$/.test(options.e2eeOffer))
  ) {
    throw new Error('Invalid encrypted machine pairing command');
  }

  if (options.e2eeOffer) {
    return {
      command: `lodynest machine pair --offer ${shQuote(options.e2eeOffer)}`,
      windowsCommand: `lodynest machine pair --offer ${psQuote(options.e2eeOffer)}`,
    };
  }

  if (options.auth) {
    return {
      command: `lodynest cloud pair --token ${shQuote(options.auth)} && lodynest start`,
      windowsCommand: `lodynest cloud pair --token ${psQuote(options.auth)}; lodynest start`,
    };
  }

  return {
    command: `lodynest cloud connect '<lodynest://v1?...>' && lodynest start`,
    windowsCommand: `lodynest cloud connect '<lodynest://v1?...>'; lodynest start`,
  };
}
