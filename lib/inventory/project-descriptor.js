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
module.exports={buildProjectDescriptor};
