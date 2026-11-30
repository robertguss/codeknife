//! Cross-file owner linking, import graph resolution, wrapper wiring, and call resolution.

use std::collections::HashMap;
use std::path::Path;

use codeknife_core::model::{
    CodeModel, FileId, ImportEdge, ItemId, ItemKind, Language, NodeId, RefKind, WrapperKind,
};

use crate::types::{ExtractedImport, ExtractedRef, ExtractedTest, ExtractedWrapper};

pub struct PendingLinks {
    pub wrappers: Vec<(ItemId, NodeId, ExtractedWrapper)>,
    pub refs: Vec<(usize, ExtractedRef, NodeId, FileId)>,
    pub raw_imports: Vec<(FileId, NodeId, String, ExtractedImport)>,
    pub tests: Vec<(ItemId, FileId, ExtractedTest)>,
}

struct TypeLookup {
    by_mod_name: HashMap<(NodeId, String), ItemId>,
    by_name: HashMap<String, ItemId>,
    field_by_owner: HashMap<(ItemId, String), ItemId>,
}

/// Resolves owners, wrappers, imports, references, and test units into `model`.
pub fn link_all(model: &mut CodeModel, pending: PendingLinks) {
    let lookup = link_owners_and_fields(model);
    let imports_by_file = resolve_imports(model, pending.raw_imports);
    link_wrappers(model, pending.wrappers, &lookup, &imports_by_file);
    link_references(model, pending.refs, &imports_by_file);
    link_tests(model, pending.tests);
}

fn link_owners_and_fields(model: &mut CodeModel) -> TypeLookup {
    let mut by_mod_name = HashMap::new();
    let mut by_name = HashMap::new();
    let mut field_by_owner = HashMap::new();

    for item in &model.items {
        if is_type_declaration(item.kind) {
            by_mod_name.insert((item.module, item.name.clone()), item.id);
            by_name.entry(item.name.clone()).or_insert(item.id);
        }
    }
    for i in 0..model.items.len() {
        let Some(owner) = model.items[i].owner_name.clone() else {
            continue;
        };
        let oid = by_mod_name
            .get(&(model.items[i].module, owner.clone()))
            .or_else(|| by_name.get(&owner))
            .copied();
        model.items[i].owner_type = oid;
        if model.items[i].kind == ItemKind::Field
            && let Some(owner_id) = oid
        {
            field_by_owner.insert((owner_id, model.items[i].name.clone()), model.items[i].id);
        }
    }
    TypeLookup {
        by_mod_name,
        by_name,
        field_by_owner,
    }
}

fn is_type_declaration(kind: ItemKind) -> bool {
    matches!(
        kind,
        ItemKind::Struct | ItemKind::Class | ItemKind::Enum | ItemKind::Trait | ItemKind::Interface
    )
}

fn resolve_imports(
    model: &mut CodeModel,
    raw_imports: Vec<(FileId, NodeId, String, ExtractedImport)>,
) -> HashMap<FileId, Vec<NodeId>> {
    let mut imports_by_file: HashMap<FileId, Vec<NodeId>> = HashMap::new();
    for (fid, from_mod, rel_path, imp) in raw_imports {
        let adp = crate::registry::adapter_for(model.file(fid).language);
        if let Some(to_mod) = adp.resolve_module(from_mod, &rel_path, &imp.raw_path, &model.tree) {
            imports_by_file.entry(fid).or_default().push(to_mod);
            model.imports.push(ImportEdge {
                from_file: fid,
                from_module: from_mod,
                to_module: to_mod,
                raw_path: imp.raw_path,
                line: imp.line,
            });
        }
    }
    imports_by_file
}

fn link_wrappers(
    model: &mut CodeModel,
    wrappers: Vec<(ItemId, NodeId, ExtractedWrapper)>,
    lookup: &TypeLookup,
    imports_by_file: &HashMap<FileId, Vec<NodeId>>,
) {
    let mut linker = WrapperLinker {
        model,
        lookup,
        imports_by_file,
    };
    for (wid, mod_id, w) in wrappers {
        match w {
            ExtractedWrapper::Forwarder { target_name } => {
                linker.link_forwarder(wid, mod_id, &target_name);
            }
            ExtractedWrapper::FieldAccessor {
                owner_name,
                field_name,
                mutable,
            } => {
                linker.link_field_accessor((wid, mod_id, mutable), (&owner_name, field_name));
            }
        }
    }
}

struct WrapperLinker<'a> {
    model: &'a mut CodeModel,
    lookup: &'a TypeLookup,
    imports_by_file: &'a HashMap<FileId, Vec<NodeId>>,
}

impl WrapperLinker<'_> {
    fn link_forwarder(&mut self, wid: ItemId, mod_id: NodeId, target_name: &str) {
        let lang = self
            .model
            .file(self.model.items[wid.0 as usize].file)
            .language;
        let req = RefLookup {
            from_mod: mod_id,
            from_lang: lang,
            kind: RefKind::Call,
            qualifier: None,
            target_name,
            from_file: None,
        };
        if let Some(tid) = resolve_target_item(self.model, &req, self.imports_by_file) {
            self.model
                .wrappers
                .insert(wid, WrapperKind::Forwarder { target: tid });
        }
    }

    fn link_field_accessor(
        &mut self,
        (wid, mod_id, mutable): (ItemId, NodeId, bool),
        (owner_name, field_name): (&str, String),
    ) {
        let oid = self
            .lookup
            .by_mod_name
            .get(&(mod_id, owner_name.to_string()))
            .or_else(|| self.lookup.by_name.get(owner_name));
        if let Some(&owner_id) = oid
            && let Some(&fid) = self.lookup.field_by_owner.get(&(owner_id, field_name))
        {
            self.model.wrappers.insert(
                wid,
                WrapperKind::FieldAccessor {
                    field: fid,
                    mutable,
                },
            );
        }
    }
}

fn link_references(
    model: &mut CodeModel,
    pending_refs: Vec<(usize, ExtractedRef, NodeId, FileId)>,
    imports_by_file: &HashMap<FileId, Vec<NodeId>>,
) {
    for (from_idx, r, from_mod, from_file) in pending_refs {
        let from_item = (from_idx < model.items.len()).then_some(ItemId(from_idx as u32));
        let from_lang = model.file(from_file).language;
        let target_item = resolve_target_item(
            model,
            &RefLookup {
                from_mod,
                from_lang,
                kind: r.kind,
                qualifier: r.qualifier.as_deref(),
                target_name: &r.target_name,
                from_file: Some(from_file),
            },
            imports_by_file,
        );
        let target_module = target_item.map(|id| model.items[id.0 as usize].module);
        model.references.push(codeknife_core::model::Reference {
            from_file,
            from_module: from_mod,
            from_item,
            target_name: r.target_name,
            target_item,
            target_module,
            kind: r.kind,
            line: r.line,
            in_test: r.in_test,
        });
    }
}

fn link_tests(model: &mut CodeModel, pending_tests: Vec<(ItemId, FileId, ExtractedTest)>) {
    for (item_id, fid, t) in pending_tests {
        model.tests.push(codeknife_core::model::TestUnit {
            id: item_id,
            file: fid,
            name: t.name,
            start_line: t.start_line,
            end_line: t.end_line,
            line_count: t.end_line.saturating_sub(t.start_line) + 1,
            total_assertions: t.total_assertions,
            weak_assertions: t.weak_assertions,
            mock_setups: t.mock_setups,
            mock_assertions: t.mock_assertions,
            control_flow_branches: t.control_flow_branches,
            impl_coupled_assertions: t.impl_coupled_assertions,
            flake_smells: t.flake_smells,
        });
    }
}

struct RefLookup<'a> {
    from_mod: NodeId,
    from_lang: Language,
    kind: RefKind,
    qualifier: Option<&'a str>,
    target_name: &'a str,
    from_file: Option<FileId>,
}

fn resolve_target_item(
    model: &CodeModel,
    lookup: &RefLookup<'_>,
    imports_by_file: &HashMap<FileId, Vec<NodeId>>,
) -> Option<ItemId> {
    let raw_candidates = model.items_by_name.get(lookup.target_name)?;
    let candidates: Vec<ItemId> = raw_candidates
        .iter()
        .copied()
        .filter(|&cid| model.file(model.items[cid.0 as usize].file).language == lookup.from_lang)
        .collect();
    if candidates.is_empty() {
        return None;
    }
    let imps: &[NodeId] = lookup
        .from_file
        .and_then(|fid| imports_by_file.get(&fid))
        .map(Vec::as_slice)
        .unwrap_or(&[]);

    if matches!(lookup.kind, RefKind::FieldRead | RefKind::FieldWrite) {
        return resolve_field_ref(model, lookup, &candidates, imps);
    }
    resolve_callable_ref(model, lookup, &candidates, imps)
}

fn resolve_field_ref(
    model: &CodeModel,
    lookup: &RefLookup<'_>,
    candidates: &[ItemId],
    imps: &[NodeId],
) -> Option<ItemId> {
    let in_scope: Vec<ItemId> = candidates
        .iter()
        .copied()
        .filter(|&cid| {
            let item = &model.items[cid.0 as usize];
            item.kind == ItemKind::Field
                && (item.module == lookup.from_mod || imps.contains(&item.module))
        })
        .collect();
    if in_scope.len() == 1 {
        return Some(in_scope[0]);
    }
    if let Some(q) = lookup.qualifier {
        let matched: Vec<ItemId> = in_scope
            .iter()
            .copied()
            .filter(|&cid| model.items[cid.0 as usize].owner_name.as_deref() == Some(q))
            .collect();
        if matched.len() == 1 {
            return Some(matched[0]);
        }
    }
    in_scope
        .into_iter()
        .find(|&cid| model.items[cid.0 as usize].module == lookup.from_mod)
}

fn resolve_callable_ref(
    model: &CodeModel,
    lookup: &RefLookup<'_>,
    candidates: &[ItemId],
    imps: &[NodeId],
) -> Option<ItemId> {
    let callables: Vec<ItemId> = candidates
        .iter()
        .copied()
        .filter(|&cid| is_callable_kind(model.items[cid.0 as usize].kind))
        .collect();
    let scoped: Vec<ItemId> = callables
        .iter()
        .copied()
        .filter(|&cid| in_call_scope(model, cid, lookup, imps))
        .collect();

    if let Some(q) = lookup.qualifier
        && let Some(hit) = match_qualified(model, q, &scoped, &callables)
    {
        return Some(hit);
    }
    if callables.len() == 1 {
        return scoped.first().copied();
    }
    scoped
        .iter()
        .find(|&&cid| model.items[cid.0 as usize].module == lookup.from_mod)
        .or_else(|| {
            scoped
                .iter()
                .find(|&&cid| imps.contains(&model.items[cid.0 as usize].module))
        })
        .copied()
}

fn is_callable_kind(kind: ItemKind) -> bool {
    matches!(
        kind,
        ItemKind::Function | ItemKind::Method | ItemKind::Const | ItemKind::Route | ItemKind::Test
    )
}

fn in_call_scope(model: &CodeModel, cid: ItemId, lookup: &RefLookup<'_>, imps: &[NodeId]) -> bool {
    let item = &model.items[cid.0 as usize];
    if item.module == lookup.from_mod || imps.contains(&item.module) {
        return true;
    }
    let Some(fid) = lookup.from_file else {
        return false;
    };
    Path::new(&model.file(fid).path).parent() == Path::new(&model.file(item.file).path).parent()
}

fn match_qualified(
    model: &CodeModel,
    q: &str,
    scoped: &[ItemId],
    all_callables: &[ItemId],
) -> Option<ItemId> {
    for &cid in scoped {
        let item = &model.items[cid.0 as usize];
        if item.owner_name.as_deref() == Some(q) || item.qual_name.contains(q) {
            return Some(cid);
        }
    }
    let mod_suffix = format!("::{q}");
    all_callables.iter().copied().find(|&cid| {
        let item = &model.items[cid.0 as usize];
        model
            .tree
            .get(item.module)
            .is_some_and(|m| m.name == q || m.qual_name.ends_with(&mod_suffix))
    })
}
