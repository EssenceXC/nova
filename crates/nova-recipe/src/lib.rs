//! `nova-recipe`: the recipe format of Favor Linux.
//!
//! - [`schema`]: strict serde model of `recipe.toml`
//! - [`version`]: `[epoch:]version-release` parsing and `vercmp`
//! - [`vars`]: `${var}` substitution
//! - [`lint`]: the lint rules (E0xx/W0xx) of docs/recipe-format.md §20
//! - [`repo`]: loading a recipe repository
//!
//! The specification is docs/recipe-format.md.

pub mod lint;
pub mod name;
pub mod repo;
pub mod schema;
pub mod vars;
pub mod version;

pub use lint::{Diagnostic, Level, LintContext, lint_file, lint_recipe, lint_repo, parse_recipe};
pub use repo::{RecipeEntry, RepoIndex};
pub use schema::Recipe;
pub use version::{Dependency, Version, vercmp};
