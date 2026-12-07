//! Loading a recipe repository (`<root>/<category>/<name>/recipe.toml`).

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::io;
use std::path::{Path, PathBuf};

use crate::lint::{Diagnostic, parse_recipe};
use crate::schema::Recipe;
use crate::version::Dependency;

/// One successfully parsed recipe.
#[derive(Debug, Clone)]
pub struct RecipeEntry {
    /// Path of `recipe.toml`.
    pub path: PathBuf,
    /// Directory containing `recipe.toml`.
    pub dir: PathBuf,
    pub recipe: Recipe,
}

/// All recipes of a repository.
#[derive(Debug, Clone)]
pub struct RepoIndex {
    pub root: PathBuf,
    pub recipes: Vec<RecipeEntry>,
    /// Recipes that failed to parse (E001/E002).
    pub failures: Vec<Diagnostic>,
}

/// Directories at the top level of a repository that never contain recipes.
const NON_CATEGORY_DIRS: &[&str] = &["keys", "target"];

fn sorted_subdirs(dir: &Path) -> io::Result<Vec<PathBuf>> {
    let mut v = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        if name.to_string_lossy().starts_with('.') {
            continue;
        }
        if entry.file_type()?.is_dir() {
            v.push(entry.path());
        }
    }
    v.sort();
    Ok(v)
}

impl RepoIndex {
    /// Find the repository root: the nearest ancestor of `start` (inclusive)
    /// that contains `repo.toml`.
    pub fn find_root(start: &Path) -> Option<PathBuf> {
        let start = if start.is_file() { start.parent()? } else { start };
        let start = std::fs::canonicalize(start).ok()?;
        start.ancestors().find(|p| p.join("repo.toml").is_file()).map(Path::to_path_buf)
    }

    /// Load every `<category>/<name>/recipe.toml` below `root`.
    pub fn load(root: &Path) -> io::Result<Self> {
        let mut recipes = Vec::new();
        let mut failures = Vec::new();
        for category in sorted_subdirs(root)? {
            let cat_name = category.file_name().unwrap_or_default().to_string_lossy();
            if NON_CATEGORY_DIRS.contains(&cat_name.as_ref()) {
                continue;
            }
            for dir in sorted_subdirs(&category)? {
                let path = dir.join("recipe.toml");
                if !path.is_file() {
                    continue;
                }
                let text = std::fs::read_to_string(&path)?;
                match parse_recipe(&text) {
                    Ok(recipe) => recipes.push(RecipeEntry { path, dir, recipe }),
                    Err(d) => failures.push(d.with_file(&path)),
                }
            }
        }
        Ok(Self { root: root.to_path_buf(), recipes, failures })
    }

    pub fn get(&self, name: &str) -> Option<&RecipeEntry> {
        self.recipes.iter().find(|e| e.recipe.package.name == name)
    }

    /// Every name a dependency may refer to: packages, `provides`, `-32` variants.
    pub fn known_packages(&self) -> HashSet<String> {
        self.recipes.iter().flat_map(|e| e.recipe.provided_names()).collect()
    }

    /// Map from any provided name to the recipe(s) providing it.
    fn providers(&self) -> BTreeMap<String, Vec<String>> {
        let mut m: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for e in &self.recipes {
            for n in e.recipe.provided_names() {
                m.entry(n).or_default().push(e.recipe.package.name.clone());
            }
        }
        m
    }

    /// Runtime dependency graph between recipes (declared runtime deps plus
    /// runtime deps of options that are on by default).
    pub fn runtime_graph(&self) -> BTreeMap<String, BTreeSet<String>> {
        let providers = self.providers();
        let mut g: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for e in &self.recipes {
            let r = &e.recipe;
            let option_deps = r
                .options
                .values()
                .filter(|o| o.default == Some(true))
                .flat_map(|o| o.dependencies.runtime.iter());
            let edges = g.entry(r.package.name.clone()).or_default();
            for dep in r.dependencies.runtime.iter().chain(option_deps) {
                let Ok(dep) = dep.parse::<Dependency>() else { continue };
                if let Some(targets) = providers.get(&dep.name) {
                    edges.extend(targets.iter().cloned());
                }
            }
        }
        g
    }

    /// Runtime dependency cycles, each as a path `a -> b -> … -> a`.
    /// Every strongly connected component is reported once.
    pub fn runtime_cycles(&self) -> Vec<Vec<String>> {
        let g = self.runtime_graph();
        strongly_connected(&g)
            .into_iter()
            .filter(|scc| scc.len() > 1 || g[&scc[0]].contains(&scc[0]))
            .map(|scc| cycle_path(&g, &scc))
            .collect()
    }
}

/// Tarjan's algorithm (iterative). Components come out with sorted members.
fn strongly_connected(g: &BTreeMap<String, BTreeSet<String>>) -> Vec<Vec<String>> {
    let names: Vec<&String> = g.keys().collect();
    let idx: BTreeMap<&String, usize> = names.iter().enumerate().map(|(i, n)| (*n, i)).collect();
    let adj: Vec<Vec<usize>> = names
        .iter()
        .map(|n| g[*n].iter().filter_map(|t| idx.get(t).copied()).collect())
        .collect();

    let n = names.len();
    let mut index = vec![usize::MAX; n];
    let mut low = vec![0; n];
    let mut on_stack = vec![false; n];
    let mut stack = Vec::new();
    let mut next = 0;
    let mut out = Vec::new();

    for root in 0..n {
        if index[root] != usize::MAX {
            continue;
        }
        let mut work: Vec<(usize, usize)> = vec![(root, 0)];
        while let Some(&mut (v, ref mut child)) = work.last_mut() {
            if *child == 0 && index[v] == usize::MAX {
                index[v] = next;
                low[v] = next;
                next += 1;
                stack.push(v);
                on_stack[v] = true;
            }
            if let Some(&w) = adj[v].get(*child) {
                *child += 1;
                if index[w] == usize::MAX {
                    work.push((w, 0));
                } else if on_stack[w] {
                    low[v] = low[v].min(index[w]);
                }
                continue;
            }
            work.pop();
            if let Some(&(parent, _)) = work.last() {
                low[parent] = low[parent].min(low[v]);
            }
            if low[v] == index[v] {
                let mut comp = Vec::new();
                loop {
                    let w = stack.pop().expect("tarjan stack");
                    on_stack[w] = false;
                    comp.push(names[w].clone());
                    if w == v {
                        break;
                    }
                }
                comp.sort();
                out.push(comp);
            }
        }
    }
    out.sort();
    out
}

/// A concrete cycle through the first member of a strongly connected component.
fn cycle_path(g: &BTreeMap<String, BTreeSet<String>>, scc: &[String]) -> Vec<String> {
    let start = &scc[0];
    let members: BTreeSet<&String> = scc.iter().collect();
    let mut prev: BTreeMap<&String, &String> = BTreeMap::new();
    let mut queue = VecDeque::from([start]);
    while let Some(v) = queue.pop_front() {
        for w in &g[v] {
            if !members.contains(w) {
                continue;
            }
            if w == start {
                let mut path = vec![start.clone()];
                let mut cur = v;
                while cur != start {
                    path.push(cur.clone());
                    cur = prev[cur];
                }
                path.push(start.clone());
                let len = path.len();
                path[1..len - 1].reverse();
                return path;
            }
            if !prev.contains_key(w) {
                prev.insert(w, v);
                queue.push_back(w);
            }
        }
    }
    scc.to_vec()
}
