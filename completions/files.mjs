// Bun embeds the completion scripts in the standalone CLI (vigievuln.js --completion). Node reads them from the package.
import bash from './vigievuln.bash' with { type: 'file' };
import zsh from './vigievuln.zsh' with { type: 'file' };
export default { bash, zsh };
