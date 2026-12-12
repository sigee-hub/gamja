//! Sparse document projection preserving map hierarchy and list order.

use super::{
    ast::{AttrPath, PathSegment},
    parser,
};
use contracts::table::{AttributeValue, Item};
use model::{Error, Result};
use std::{borrow::Borrow, collections::BTreeMap};

const PROJECTION_OVERLAP: &str = "two document paths overlap in a single projection expression";

/// Compiled `ProjectionExpression` with lexicographically sorted, disjoint paths.
#[derive(Clone, Debug)]
pub struct CompiledProjection {
    paths: Vec<AttrPath>,
}

impl CompiledProjection {
    /// Resolves aliases and rejects overlapping paths before reading any item.
    pub fn compile(projection_expr: &str, names: &BTreeMap<String, String>) -> Result<Self> {
        let mut paths = parser::parse_projection(projection_expr, names)?;
        sort_disjoint_paths(&mut paths, PROJECTION_OVERLAP)?;
        Ok(Self { paths })
    }

    /// Alias-resolved, disjoint paths for storage projection planning.
    pub(crate) fn paths(&self) -> &[AttrPath] {
        &self.paths
    }

    /// Applies the projection to `item`, returning a sparse `Item`.
    pub fn apply(&self, item: &Item) -> Result<Item> {
        Ok(project_map(item, &self.paths, 0))
    }
}

/// Extracts only the projected paths from `item`, preserving map hierarchy and list order.
pub fn apply_projection(item: &Item, paths: &[AttrPath]) -> Result<Item> {
    apply_uncompiled_projection(item, paths.iter())
}

/// Extracts only the projected path references from `item` without cloning `AttrPath` values.
pub fn apply_projection_refs(item: &Item, paths: &[&AttrPath]) -> Result<Item> {
    apply_uncompiled_projection(item, paths.iter().copied())
}

fn apply_uncompiled_projection<'a>(
    item: &Item,
    paths: impl Iterator<Item = &'a AttrPath>,
) -> Result<Item> {
    let mut paths: Vec<_> = paths.filter(|path| path.top_attr().is_some()).collect();
    sort_disjoint_paths(&mut paths, PROJECTION_OVERLAP)?;
    Ok(project_map(item, &paths, 0))
}

pub(crate) fn sort_disjoint_paths<P: Borrow<AttrPath>>(
    paths: &mut [P],
    overlap_message: &'static str,
) -> Result<()> {
    paths.sort_unstable_by(|a, b| a.borrow().0.cmp(&b.borrow().0));
    // A path precedes its descendants, which immediately follow it as a group.
    if paths
        .windows(2)
        .any(|pair| pair[0].borrow().overlaps(pair[1].borrow()))
    {
        return Err(Error::InvalidArgument(overlap_message.into()));
    }
    Ok(())
}

fn paths_by_segment<P: Borrow<AttrPath>>(
    paths: &[P],
    depth: usize,
) -> impl Iterator<Item = (&PathSegment, &[P])> {
    paths
        .chunk_by(move |a, b| a.borrow().0[depth] == b.borrow().0[depth])
        .map(move |group| (&group[0].borrow().0[depth], group))
}

fn project_map<P: Borrow<AttrPath>>(map: &Item, paths: &[P], depth: usize) -> Item {
    paths_by_segment(paths, depth)
        .filter_map(|(segment, group)| {
            let PathSegment::Attr(name) = segment else {
                return None;
            };
            let value = project_value(map.get(name)?, group, depth + 1)?;
            Some((name.clone(), value))
        })
        .collect()
}

fn project_value<P: Borrow<AttrPath>>(
    value: &AttributeValue,
    paths: &[P],
    depth: usize,
) -> Option<AttributeValue> {
    if paths[0].borrow().0.len() == depth {
        return Some(value.clone());
    }

    match value {
        AttributeValue::M(map) => {
            let projected = project_map(map, paths, depth);
            (!projected.is_empty()).then_some(AttributeValue::M(projected))
        }
        AttributeValue::L(list) => {
            let projected: Vec<_> = paths_by_segment(paths, depth)
                .filter_map(|(segment, group)| {
                    let PathSegment::Index(index) = segment else {
                        return None;
                    };
                    project_value(list.get(*index)?, group, depth + 1)
                })
                .collect();
            (!projected.is_empty()).then_some(AttributeValue::L(projected))
        }
        _ => None,
    }
}
