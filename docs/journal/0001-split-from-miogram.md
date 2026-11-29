# 0001. ktcalls splits from miogram

## what

the owner's decision: the call engine, until now the module `:ktcalls` of miogram (journals 1101 and 1112 to 1121
there), is its own repository, Miogram/ktcalls on github and forgejo, included by the app like ktproto
(`includeBuild("../ktcalls")`, miogram's journal 1131)

## how

- history: `git filter-repo --path ktcalls/` over a clone of miogram's main at 0a2742330 keeps the 10 commits that
  touched the module, with their messages, dates, author and committer (cnx8uae), and the files under `ktcalls/`, so
  the module keeps its folder and `git log --follow` reaches its first commit. journal numbers in those commits are
  miogram's
- a build of its own around the module: `settings.gradle.kts` (`rootProject.name = "ktcalls"`, `include(":ktcalls")`),
  a root `build.gradle.kts` with agp and kotlin on the classpath only, the gradle wrapper and `gradle.properties` as in
  miogram, `gradle/libs.versions.toml` with what the module uses. agp (9.5.1) and kotlin (2.4.21) stay miogram's, one
  agp across the composite as with ktproto, and the module compiles with the kotlin it compiled with in the app
- `version=0.1.0` in `gradle.properties`, `group = "cn.ellerotta.ktcalls"` in the module's build file only: the app
  depends on `cn.ellerotta.ktcalls:ktcalls`, which gradle substitutes with this build's `:ktcalls`. a group in
  `gradle.properties` gives the root project, also named ktcalls, the same coordinates, and the app's first build
  failed with "Module version 'cn.ellerotta.ktcalls:ktcalls:0.1.0' is not unique in composite"
- lint: miogram's `:app:lintProdRelease` ran `NewApi` and `WrongConstant` over the module (`checkDependencies`); an
  included build is a library to it, so the module runs them itself (`:ktcalls:lintRelease`) and the app's forgejo ci
  calls it as `:ktcalls:ktcalls:lintRelease`
- `maven-publish` with the `release` variant: the app's public mirror builds without the private repositories from
  prebuilt artifacts (`scripts/publish-mirror.sh --with-ktproto` there)
- the test table moved here (`docs/TESTING.md`); the app keeps `KtCallsEngineTest`, its adapter's test

## verification

see miogram's journal 1131: the tests run through the app's build on the build pc
