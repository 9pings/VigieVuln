// Bun embeds the asset in the standalone CLI. Node reads it from the installed package.
import filename from './hivex.wasm' with {type:'file'};
export default filename;
