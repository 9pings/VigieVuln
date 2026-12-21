"use strict";

const {cleanVersion} = require("./deps-descriptor");
const SAFE_COORD = /^[A-Za-z0-9@._+\/-]+$/;
/** Build a path-free descriptor. Unknown relations stay unknown, never direct. */
function buildProjectDescriptor(resolved, {generator="vigievuln", imageReferences, images=true} = {}) {
  const deps = [];
  for (const dep of resolved.values()) {
    if (!dep || typeof dep.ecosystem !== "string" || !SAFE_COORD.test(dep.ecosystem) ||
        typeof dep.name !== "string" || !SAFE_COORD.test(dep.name) || dep.name.includes("..") ||
        (dep.namespace && (!SAFE_COORD.test(dep.namespace) || dep.namespace.includes("..")))) continue;
    const versions = [...new Set((Array.isArray(dep.versions) && dep.versions.length ? dep.versions : [dep.version]).map(cleanVersion).filter(Boolean))];
    for (const version of versions.length ? versions : [null]) {
      let relation = dep.versionRelations?.[version] || "unknown";
      if (Array.isArray(relation)) relation = relation.includes("unknown") ? "unknown" : relation.includes("direct") ? "direct"
        : relation.length && relation.every(r => r === "transitive") ? "transitive" : "unknown";
      if (!["direct","transitive","unknown"].includes(relation)) relation = "unknown";
      // A Maven dependency declared without its own version takes the managed one. With a
      // single resolved version there is nothing else the declaration could designate.
      if (relation === "unknown" && dep.declaredDirect === true && dep.ecosystem === "maven" && version && versions.length === 1) relation = "direct";
      // Managed pins and embedded binaries cannot be direct declarations.
      if (dep.managedOnly || ["embedded","binary"].includes(dep.provenance)) relation = "unknown";
      const ecosystemType = typeof dep.ecosystemType === "string" && /^[A-Za-z0-9._-]+$/.test(dep.ecosystemType) ? dep.ecosystemType : dep.ecosystem;
      let scoped = dep;
      if (dep.ecosystem === 'cargo') {
        const match = {dep:{...dep,version}};
        require('../findings/attribution').attributeMatchOrigins([match]);
        scoped = match.dep;
      }
      const scope = typeof scoped.scope === "string" && /^[A-Za-z0-9._-]+$/.test(scoped.scope) ? scoped.scope : "prod";
      deps.push({ecosystem:dep.ecosystem,ecosystemType,
        ...(dep.ecosystem === 'cargo' && dep.cargoSource != null && !require('../codecs/cargo/parse').isPublicSource(dep.cargoSource) ? { cargoNonPublic: true } : {}),
        namespace:dep.namespace || "",name:dep.name,version,versions:version ? [version] : [],
        scope,isDev:!!scoped.isDev,relation});
    }
  }
  deps.sort((a,b)=>`${a.ecosystem}\0${a.namespace}\0${a.name}\0${a.version || ""}`.localeCompare(`${b.ecosystem}\0${b.namespace}\0${b.name}\0${b.version || ""}`));
  const refs=require("./deps-descriptor").serializeImageReferences(imageReferences,{images});
  return {schema:"fad-deps/2",generator,deps,...(refs.length?{imageReferences:refs}:{})};
}
// Collect a project's dependencies locally (manifests and lock files, no network, no scan) and
// return the sanitized fad-deps/2 descriptor the hosted service monitors.
async function collectDescriptor(root, opts = {}, warn = () => {}) {
  const fs = require("node:fs"), path = require("node:path");
  const srcRoot = fs.realpathSync(path.resolve(root));
  if (!fs.statSync(srcRoot).isDirectory()) throw new Error("a project directory is required");
  const { detectCodecs, allCodecs, getCodec } = require("../codecs");
  const { resolveActiveCodecs } = require("../codecs/select");
  const eco = String(opts.ecosystem || "auto").toLowerCase();
  const known = allCodecs().map(c => c.id);
  if (!["auto", "all", "both"].includes(eco) && eco.split(",").some(id => !known.includes(id.trim())))
    throw new Error("unknown ecosystem; expected auto, all, or registered codec names");
  const walkOpts = { srcRoot, excludePath: opts.excludePath || [], defaultExcludes: opts.defaultExcludes !== false };
  const excluded = opts.exclude ? new RegExp(opts.exclude) : null;
  const candidates = eco === "auto" ? (await detectCodecs(srcRoot, walkOpts)).map(c => c.id) : known;
  const resolved = new Map();
  for (const id of new Set(resolveActiveCodecs(eco, candidates).map(id => id === "yarn" ? "npm" : id))) {
    // npm.collect also reads yarn.lock; collect a shared npm/yarn tree only once.
    // collect is a local parser: no registry, transitive resolver, native scanner or application assessment.
    const collected = await getCodec(id).collect(srcRoot, { ...walkOpts, offline: true,
      ignoreTest: !!opts.ignoreTest, deps2Exclude: excluded, scanJars: true });
    for (const [key, dep] of collected.deps) resolved.set(`${id}:${key}`, dep);
    for (const warning of collected.warnings || []) warn(warning.message);
  }
  const descriptor = require("../service/project-client").sanitizeDescriptor(buildProjectDescriptor(resolved));
  // Also apply exclusions centrally: not every codec consumes deps2Exclude.
  if (excluded) descriptor.deps = descriptor.deps.filter(d => !excluded.test(d.namespace ? `${d.namespace}:${d.name}` : d.name));
  const unknown = descriptor.deps.filter(d => d.relation === "unknown").length;
  if (unknown) warn(`${unknown} dependency version(s) have unknown relations and are excluded from monitoring.`);
  return descriptor;
}
module.exports={buildProjectDescriptor,collectDescriptor};
