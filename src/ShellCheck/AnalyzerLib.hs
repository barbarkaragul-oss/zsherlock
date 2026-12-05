{-
    Copyright 2012-2022 Vidar Holen

    This file is part of ShellCheck.
    https://www.shellcheck.net

    ShellCheck is free software: you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    ShellCheck is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with this program.  If not, see <https://www.gnu.org/licenses/>.
-}
{-# LANGUAGE FlexibleContexts #-}
{-# LANGUAGE TemplateHaskell  #-}
module ShellCheck.AnalyzerLib where

import ShellCheck.AST
import ShellCheck.ASTLib
import qualified ShellCheck.CFGAnalysis as CF
import ShellCheck.Data
import ShellCheck.Interface
import ShellCheck.Parser
import ShellCheck.Prelude
import ShellCheck.Regex

import Control.Arrow (first)
import Control.DeepSeq
import Control.Monad
import Control.Monad.Identity
import Control.Monad.RWS
import Control.Monad.State
import Control.Monad.Writer
import Data.Char
import Data.List
import Data.Maybe
import Data.Semigroup
import qualified Data.List.NonEmpty as NE
import qualified Data.Map as Map
import qualified Data.Set as Set
import System.FilePath (takeFileName)

import Test.QuickCheck.All (forAllProperties)
import Test.QuickCheck.Test (maxSuccess, quickCheckWithResult, stdArgs)

type Analysis = AnalyzerM ()
type AnalyzerM a = RWS Parameters [TokenComment] Cache a
nullCheck = const $ return ()


data Checker = Checker {
    perScript :: Root -> Analysis,
    perToken  :: Token -> Analysis
}

runChecker :: Parameters -> Checker -> [TokenComment]
runChecker params checker = notes
    where
        root = rootNode params
        check = perScript checker `composeAnalyzers` (\(Root x) -> void $ doAnalysis (perToken checker) x)
        notes = snd $ evalRWS (check $ Root root) params Cache

instance Semigroup Checker where
    (<>) x y = Checker {
        perScript = perScript x `composeAnalyzers` perScript y,
        perToken = perToken x `composeAnalyzers` perToken y
        }

instance Monoid Checker where
    mempty = Checker {
        perScript = nullCheck,
        perToken = nullCheck
        }
    mappend = (Data.Semigroup.<>)

composeAnalyzers :: (a -> Analysis) -> (a -> Analysis) -> a -> Analysis
composeAnalyzers f g x = f x >> g x

data Parameters = Parameters {
    -- Whether this script has 'set -a' or 'set -o allexport' anywhere.
    -- In zsh, not counting a function that keeps its options local: see
    -- zshLocalOptionScopes and hasAllexportAt.
    hasAllexport       :: Bool,
    -- Whether this script has the 'lastpipe' option set/default.
    hasLastpipe        :: Bool,
    -- Whether this script has the 'inherit_errexit' option set/default.
    hasInheritErrexit  :: Bool,
    -- Whether this script has 'set -e' or 'set -o errexit' anywhere.
    -- In zsh, not counting a function that keeps its options local.
    hasErrexit         :: Bool,
    -- Whether this script has 'set -f' or 'set -o noglob' anywhere.
    hasNoglob          :: Bool,
    -- Whether this script has 'set -o pipefail' anywhere.
    -- In zsh, not counting a function that keeps its options local.
    hasPipefail        :: Bool,
    -- Whether this script has 'shopt -s execfail' anywhere.
    hasExecfail        :: Bool,
    -- Whether this zsh script turns on shwordsplit, globsubst or ksharrays,
    -- or emulates sh, ksh or csh, outside functions and subshells.
    hasZshShCompatibility :: Bool,
    -- Whether this zsh script turns on ksharrays, or emulates sh or ksh, so
    -- that $array is only its first element.
    hasZshKshArrays :: Bool,
    -- Whether this zsh script turns on globsubst, or emulates sh, ksh or csh,
    -- so that the result of an expansion can be a pattern.
    hasZshGlobSubst :: Bool,
    -- Whether zsh's EXTENDED_GLOB syntax, like (#q) glob qualifiers, works:
    -- the script sets the option, or it has no #! line, or it's an autoloaded
    -- function file that can't run on its own, and so is a sourced file or a
    -- function, which usually gets it from the caller.
    hasZshExtendedGlob :: Bool,
    -- zsh: the command at the end of a file in the form of an autoloaded
    -- function, which calls the function of the file's name with "$@"
    zshAutoloadCall :: Maybe Id,
    -- Whether this is zsh with MULTIOS on, so that `cmd > file | cmd2`
    -- writes to both.
    hasZshMultios :: Bool,
    -- Whether a visible zsh option change enables GLOB_ASSIGN or disables EQUALS.
    setsZshGlobAssign :: Bool,
    unsetsZshEquals :: Bool,
    -- Whether a zsh script sets CONTINUE_ON_ERROR, with which it goes on with
    -- its next statement after a fatal error
    setsZshContinueOnError :: Bool,
    -- Whether a zsh script makes unset parameters an error
    unsetsZshUnset :: Bool,
    -- zsh: errexit, pipefail and allexport turned on in each function, by
    -- its Id, that keeps its options local with `setopt localoptions` or
    -- `emulate -L`, and in the functions of the script that it calls. They
    -- hold only while such a function runs.
    zshLocalOptionScopes :: Map.Map Id [ZshOptionChange],
    -- Options the earlier script-wide heuristic already used to suppress warnings.
    zshLegacyPositiveOptions :: Set.Set String,
    -- A linear (bad) analysis of data flow
    variableFlow       :: [StackData],
    -- Evidence used by zsh's echo-splitting and printf-format exceptions.
    zshArrayAssignments :: Set.Set String,
    zshCompatibilityScopes :: Set.Set Id,
    zshPriorStatements :: Map.Map Id Token,
    zshNextStatements :: Map.Map Id Token,
    -- Includes temporary assignments on calls, which can shadow a global in zsh.
    zshAssignmentSites :: Map.Map String [Token],
    -- The names that this script sets or declares as a whole, rather than
    -- only element by element as in arr[key]=value
    wholeAssignments   :: Set.Set String,
    -- The names of functions and aliases that this script defines
    definedNames       :: Set.Set String,
    -- zsh: the names after the first one of the function definitions with
    -- several names, as in `function mkcd takedir { ..; }`. They have no
    -- token, so definedNames doesn't have them: see zshDefinedNames.
    zshOtherFunctionNames :: [String],
    -- A map from Id to Token
    idMap              :: Map.Map Id Token,
    -- A map from Id to parent Token
    parentMap          :: Map.Map Id Token,
    -- The shell type, such as Bash or Ksh
    shellType          :: Shell,
    -- True if shell type was forced via flags
    shellTypeSpecified :: Bool,
    -- The root node of the AST
    rootNode           :: Token,
    -- map from token id to start and end position
    tokenPositions     :: Map.Map Id (Position, Position),
    -- Result from Control Flow Graph analysis (including data flow analysis)
    cfgAnalysis :: Maybe CF.CFGAnalysis
    } deriving (Show)

-- TODO: Cache results of common AST ops here
data Cache = Cache {}

data Scope = SubshellScope String | FunctionScope | NoneScope deriving (Show, Eq)
data StackData =
    StackScope Scope
    | StackScopeEnd
    -- (Base expression, specific position, var name, assigned values)
    | Assignment (Token, Token, String, DataType)
    | Reference (Token, Token, String)
  deriving (Show)

data DataType = DataString DataSource | DataArray DataSource
  deriving (Show)

data DataSource =
    SourceFrom [Token]
    | SourceExternal
    | SourceDeclaration
    | SourceInteger
    | SourceChecked
  deriving (Show)

data VariableState = Dead Token String | Alive deriving (Show)

defaultSpec pr = spec {
    asShellType = Nothing,
    asCheckSourced = False,
    asExecutionMode = Executed,
    asTokenPositions = prTokenPositions pr,
    asZshOtherFunctionNames = prZshOtherFunctionNames pr
} where spec = newAnalysisSpec (fromJust $ prRoot pr)

pScript s =
  let
    pSpec = newParseSpec {
        psFilename = "script",
        psScript = s
    }
  in runIdentity $ parseScript (mockedSystemInterface []) pSpec

-- Parse short literal code fragments without filesystem inputs. The limits
-- keep a secondary parse from treating large strings as whole scripts.
parseZshFragment :: String -> Maybe Token
parseZshFragment code
    | length (take 1025 code) > 1024 = Nothing
    | '`' `elem` code || length (filter (== '(') code) > 24
        || length (filter ("$(" `isPrefixOf`) $ tails code) > 4 = Nothing
    | otherwise = do
        let parsed = pScript ("#!/bin/zsh\n" ++ map replaceUnknown code ++ "\n")
        guard $ all ((/= ErrorC) . cSeverity . pcComment) (prComments parsed)
        prRoot parsed
  where
    replaceUnknown '\0' = '\x1f'
    replaceUnknown c = c

-- For testing. If parsed, returns whether there are any comments
producesComments :: Checker -> String -> Maybe Bool
producesComments c s = fmap (not . null) $ runAndGetCodes c s

-- If parsed, returns the list of codes
runAndGetCodes :: Checker -> String -> Maybe [Integer]
runAndGetCodes c s = do
        let pr = pScript s
        prRoot pr
        let spec = defaultSpec pr
        let params = makeParameters spec
        return . (sort . map (cCode . tcComment)) $ filterByAnnotation spec params $ runChecker params c

makeComment :: Severity -> Id -> Code -> String -> TokenComment
makeComment severity id code note =
    newTokenComment {
        tcId = id,
        tcComment = newComment {
            cSeverity = severity,
            cCode = code,
            cMessage = note
        }
    }

addComment note = note `deepseq` tell [note]

warn :: MonadWriter [TokenComment] m => Id -> Code -> String -> m ()
warn  id code str = addComment $ makeComment WarningC id code str
err   id code str = addComment $ makeComment ErrorC id code str
info  id code str = addComment $ makeComment InfoC id code str
style id code str = addComment $ makeComment StyleC id code str

errWithFix :: MonadWriter [TokenComment] m => Id -> Code -> String -> Fix -> m ()
errWithFix  = addCommentWithFix ErrorC
warnWithFix :: MonadWriter [TokenComment] m => Id -> Code -> String -> Fix -> m ()
warnWithFix  = addCommentWithFix WarningC
infoWithFix :: MonadWriter [TokenComment] m => Id -> Code -> String -> Fix -> m ()
infoWithFix = addCommentWithFix InfoC
styleWithFix :: MonadWriter [TokenComment] m => Id -> Code -> String -> Fix -> m ()
styleWithFix = addCommentWithFix StyleC

addCommentWithFix :: MonadWriter [TokenComment] m => Severity -> Id -> Code -> String -> Fix -> m ()
addCommentWithFix severity id code str fix =
    addComment $ makeCommentWithFix severity id code str fix

makeCommentWithFix :: Severity -> Id -> Code -> String -> Fix -> TokenComment
makeCommentWithFix severity id code str fix =
    let comment = makeComment severity id code str
        withFix = comment {
            -- If fix is empty, pretend it wasn't there.
            tcFix = if null (fixReplacements fix) then Nothing else Just fix
        }
    in force withFix

extendedAnalysisAnnotationToMode :: ExtendedAnalysisAnnotation -> ExtendedAnalysisMode
extendedAnalysisAnnotationToMode m =
    case m of
        EAANone -> ExtendedAnalysisNone
        EAALocal -> ExtendedAnalysisLocal
        EAAFull -> ExtendedAnalysisFull

-- makeParameters :: CheckSpec -> Parameters
makeParameters spec = params
  where
    extendedAnalysisMode = fromMaybe ExtendedAnalysisFull $
        msum [asExtendedAnalysis spec, extendedAnalysisAnnotationToMode <$> getExtendedAnalysisDirective root]
    params = Parameters {
        rootNode = root,
        shellType = fromMaybe (determineShell (asFallbackShell spec) root) $ asShellType spec,
        hasAllexport = shellOption (zshSetsOutsideLocalScopes "allexport") containsAllexport,
        hasErrexit = shellOption (zshSetsOutsideLocalScopes "errexit") containsErrexit,
        hasNoglob = shellOption zshDisablesGlob containsNoglob,
        hasLastpipe =
            case shellType params of
                Bash -> containsLastpipe root
                Dash -> False
                BusyboxSh -> False
                Sh   -> False
                Ksh  -> True
                -- zsh runs the last command of a pipeline in the current shell
                Zsh  -> True,
        hasInheritErrexit =
            case shellType params of
                -- POSIX mode enables inherit_errexit by default in Bash.
                Bash -> containsInheritErrexit root || containsPosix root
                Dash -> True
                BusyboxSh -> True
                Sh   -> True
                Ksh  -> False
                -- zsh's command substitutions inherit errexit
                Zsh  -> True,
        hasPipefail = shellOption (zshSetsOutsideLocalScopes "pipefail") containsPipefail,
        hasExecfail =
            case shellType params of
                Bash -> containsExecfail root
                _ -> False,
        hasZshShCompatibility =
            shellType params == Zsh && containsZshShCompatibility root,
        hasZshKshArrays =
            shellType params == Zsh && containsZshOption ["ksharrays"] ["sh", "ksh"] root,
        hasZshGlobSubst =
            shellType params == Zsh && containsZshOption ["globsubst"] ["sh", "ksh", "csh"] root,
        hasZshExtendedGlob =
            shellType params == Zsh && (not (hasShebang root) || zshSets "extendedglob"
                || isJust (zshAutoloadCall params) && zshNeedsSession params
                    && not (any resetsExtendedGlob zshChanges) && zshKeepsSessionGlob params),
        zshAutoloadCall =
            if shellType params == Zsh then zshAutoloadSelfCall (asFilename spec) root else Nothing,
        hasZshMultios =
            shellType params == Zsh && not (containsZshMultiosOff root),
        setsZshGlobAssign = shellType params == Zsh && zshSets "globassign",
        setsZshContinueOnError = shellType params == Zsh && zshSets "continueonerror",
        unsetsZshEquals = shellType params == Zsh && ZshUnsetOption "equals" `elem` zshChanges,
        unsetsZshUnset = shellType params == Zsh && ZshUnsetOption "unset" `elem` zshChanges,
        zshLocalOptionScopes =
            if shellType params /= Zsh then Map.empty else zshLocalOptionScopesOf root,
        zshLegacyPositiveOptions =
            if shellType params /= Zsh then Set.empty else zshLegacySets root,
        shellTypeSpecified = isJust (asShellType spec) || isJust (asFallbackShell spec),
        idMap = getTokenMap root,
        parentMap = getParentTree root,
        variableFlow = getVariableFlow params root,
        zshArrayAssignments = Set.fromList
            [name | Assignment (_, _, name, DataArray _) <- variableFlow params],
        zshCompatibilityScopes = zshLocalCompatibilityScopes params root,
        zshPriorStatements = Map.fromList [(getId after, before) | (before, after) <- adjacentStatements root],
        zshNextStatements = Map.fromList [(getId before, after) | (before, after) <- adjacentStatements root],
        zshAssignmentSites = Map.fromListWith (++) $
            [(name, [token]) | Assignment (_, token, name, _) <- variableFlow params]
            ++ [(name, [token]) | token@(T_Assignment _ _ name _ _) <- Map.elems (idMap params)],
        wholeAssignments =
            let isElement t = case t of
                    T_Assignment _ _ _ (_:_) _ -> True
                    TA_Assignment _ _ lhs _ -> isElement lhs
                    TA_Unary _ _ x -> isElement x
                    TA_Variable _ _ (_:_) -> True
                    -- ${name[key]:=value}
                    T_DollarBraced _ _ l -> '[' `elem` takeWhile (`notElem` "=:") (concat $ oversimplify l)
                    _ -> False
            in Set.fromList [name | Assignment (_, t, name, _) <- variableFlow params, not $ isElement t],
        definedNames =
            let names t = case t of
                    T_Function _ _ _ name _ -> [name]
                    T_SimpleCommand _ _ (_:args) | t `isUnqualifiedCommand` "alias" ->
                        [takeWhile (/= '=') s | s <- map onlyLiteralString args, '=' `elem` s]
                    _ -> []
            in Set.fromList . execWriter $ doAnalysis (tell . names) root,
        zshOtherFunctionNames = asZshOtherFunctionNames spec,
        tokenPositions = asTokenPositions spec,
        cfgAnalysis = do
            guard $ extendedAnalysisMode /= ExtendedAnalysisNone
            return $ CF.analyzeControlFlow cfParams root
    }
    cfParams = CF.CFGParameters {
        CF.cfLastpipe = hasLastpipe params,
        -- The CFG still has a single script-wide switch. Keep its previous
        -- conservative summary until it can represent options per pipeline.
        CF.cfPipefail = shellOption (zshSets "pipefail") containsPipefail,
        CF.cfNativeZsh = isNativeZsh params,
        -- In 'local' mode, sourced files are data-flow boundaries: their
        -- bodies are not inlined into the CFG (bounds memory on large
        -- mutually-sourcing trees). See CFG.cfSourceAsBoundary.
        CF.cfSourceAsBoundary = extendedAnalysisMode == ExtendedAnalysisLocal
    }
    root = asScript spec
    shellOption zshValue other = if shellType params == Zsh then zshValue else other root
    zshChanges = zshScriptOptionChanges root ++ zshOptionsInCommands root
    zshSets option = ZshSetOption option `elem` zshChanges
    -- `emulate zsh` turns EXTENDED_GLOB off, as `unsetopt extendedglob` does
    resetsExtendedGlob change = case change of
        ZshEmulate _ -> True
        ZshUnsetOption option -> option == "extendedglob"
        _ -> False
    -- An option set in a function that keeps its options local is on only
    -- there: checks ask about it per token, with hasErrexitAt and the like.
    zshSetsOutsideLocalScopes option = ZshSetOption option `elem` zshPersistentChanges
    zshPersistentChanges = zshScriptOptionChanges root ++ zshOptionsOutsideLocalScopes root
    -- A local glob change should not suppress warnings elsewhere. Use the
    -- stream that tracks persistent changes and the active option letters.
    zshDisablesGlob = ZshUnsetOption "glob" `elem` zshOptionChanges root

-- Detect shell option (`set -o errexit`, `shopt -o -s errexit`, `set -e`, `#!/bin/sh -e`)
-- This is a hack that does not account for flow control, but helps disable certain warnings
isOptionSet :: [Char] -> Maybe Char -> Token -> Bool
isOptionSet longOpt shortOpt root = isNothing $ doAnalysis (guard . not . isSetOption) root
  where
    shebangRegex c = mkRegex $ "[[:space:]]-[^-]*" ++ [c]
    isSetOption t =
        case t of
            T_Script _ (T_Literal _ str) _ | isJust shortOpt ->
                str `matches` shebangRegex (fromJust shortOpt)

            T_SimpleCommand {}  -> fromMaybe False $ do
                cmd <- getCommandName t
                let flags = map snd $ getAllFlags t
                let strings = oversimplify t
                return $ case cmd of
                    "set" ->
                        (longOpt `elem` strings && "o" `elem` flags) ||
                            isJust shortOpt && [fromJust shortOpt] `elem` flags
                    "shopt" ->
                        longOpt `elem` strings && "s" `elem` flags
                    _ -> False
            _ -> False

containsErrexit = isOptionSet "errexit" (Just 'e')
containsAllexport = isOptionSet "allexport" (Just 'a')
containsNoglob = isOptionSet "noglob" (Just 'f')
containsPipefail = isOptionSet "pipefail" Nothing
containsLastpipe = isOptionSet "lastpipe" Nothing
containsExecfail = isOptionSet "execfail" Nothing
containsInheritErrexit = isOptionSet "inherit_errexit" Nothing
containsPosix = isOptionSet "posix" Nothing

-- zsh: an option change that lasts for the rest of the script. Option names
-- are lowercase, without underscores.
data ZshOptionChange = ZshSetOption String | ZshUnsetOption String | ZshEmulate String
    | ZshGlobFlag Char Bool -- Letter and whether the flag was enabled (with '-')
    deriving (Eq, Show)

prop_zshOptionChanges1 = zshOptionChanges' "setopt local_options SH_WORD_SPLIT nomatch; unsetopt nomultios"
    == map ZshSetOption ["localoptions", "shwordsplit", "nomatch", "multios"]
prop_zshOptionChanges2 = zshOptionChanges' "set -eo pipefail -y; set +o noglobsubst"
    == [ZshSetOption "errexit", ZshSetOption "pipefail", ZshSetOption "shwordsplit", ZshSetOption "globsubst"]
prop_zshOptionChanges3 = zshOptionChanges' "emulate -L zsh -o shwordsplit; emulate rksh; emulate bash"
    == [ZshEmulate "zsh", ZshSetOption "shwordsplit", ZshEmulate "ksh", ZshEmulate "sh"]
prop_zshOptionChanges4 = null $ zshOptionChanges' "set -- -y \"$@\"; set -A opts -y; set foo -y; emulate -l sh; emulate sh -c 'true'"
prop_zshOptionChanges5 = null $ zshOptionChanges' "(setopt shwordsplit); x=$(setopt globsubst); setopt ksharrays &; setopt shwordsplit | cat; f() { emulate -L sh; setopt shwordsplit; }; g() { (( x )) && setopt ksharrays; }; () { setopt localoptions globsubst; }"
prop_zshOptionChanges6 = zshOptionChanges' "true | setopt shwordsplit; options[ksh_arrays]=on; options+=(globsubst off multios on)"
    == [ZshSetOption "shwordsplit", ZshSetOption "ksharrays", ZshUnsetOption "globsubst", ZshSetOption "multios"]
prop_zshOptionChanges7 = (zshOptionChanges . fromJust . prRoot $ pScript "#!/bin/zsh -y\ntrue")
    == [ZshSetOption "shwordsplit"]
prop_zshOptionChanges8 = zshOptionChanges' "init() { setopt ksharrays; }; () { emulate sh; }"
    == [ZshSetOption "ksharrays", ZshEmulate "sh"]
prop_zshOptionChanges9 = (zshOptionChanges . fromJust . prRoot $ pScript "#!/usr/bin/zsh --ksh-arrays --no-sh-word-split\ntrue")
    == [ZshSetOption "ksharrays", ZshUnsetOption "shwordsplit"]
zshOptionChanges' = zshOptionChanges . fromJust . prRoot . pScript . ("#!/bin/zsh\n" ++)

-- The option changes that last for the rest of the script: the ones outside
-- functions and subshells, and the unconditional ones in a function that
-- doesn't make its options local with `emulate -L` or `setopt localoptions`,
-- as in `init() { setopt ksharrays; }`. A conditional change in a function is
-- left out, since it usually restores the caller's setting, as in
-- `(( was_set )) && setopt ksh_arrays`.
zshOptionChanges root = resolveZshGlobFlags $
    zshScriptOptionChanges root ++ concatMap (zshCommandOptionChangesIn commandBuiltins) (topLevel root)
  where
    commandBuiltins = zshMayRunCommandBuiltin root
    topLevel t =
        case t of
            T_Function _ _ _ _ body -> functionLevel body
            T_AnonymousFunction _ _ body -> functionLevel body
            T_Subshell {} -> []
            T_DollarExpansion {} -> []
            T_Backticked {} -> []
            T_ProcSub {} -> []
            T_Backgrounded {} -> []
            T_KshCoprocess {} -> []
            T_CoProc {} -> []
            -- zsh runs only the last command of a pipeline in this shell
            T_Pipeline _ _ cmds@(_:_:_) -> t : topLevel (last cmds)
            OuterToken _ inner -> t : concatMap topLevel (foldr (:) [] inner)

    functionLevel body =
        if zshKeepsOptionsLocal commandBuiltins body then [] else zshUnconditionalCommands body

-- The commands of a function body that always run
zshUnconditionalCommands t =
    case t of
        T_BraceGroup _ list -> concatMap zshUnconditionalCommands list
        T_Annotation _ _ inner -> zshUnconditionalCommands inner
        T_Pipeline _ _ [command] -> zshUnconditionalCommands command
        T_Redirecting _ _ command -> zshUnconditionalCommands command
        T_SimpleCommand {} -> [t]
        _ -> []

-- Follow wrappers that execute a single command in place.
zshDirectSimpleCommand t = case t of
    T_SimpleCommand {} -> Just t
    T_Pipeline _ [] [command] -> zshDirectSimpleCommand command
    T_Redirecting _ _ command -> zshDirectSimpleCommand command
    T_Annotation _ _ command -> zshDirectSimpleCommand command
    _ -> Nothing

-- Named function definitions are not executions of their bodies.
zshOwnTokens t = case t of
    T_Function {} -> []
    OuterToken _ inner -> t : concatMap zshOwnTokens (foldr (:) [] inner)

-- The tokens whose commands and expansions run in this shell: not the bodies
-- of the functions defined here, and not what a subshell or a substitution
-- runs in a process of its own.
zshCurrentShellTokens t = case t of
    T_Function {} -> []
    T_Subshell {} -> []
    T_DollarExpansion {} -> []
    T_Backticked {} -> []
    T_ProcSub {} -> []
    OuterToken _ inner -> t : concatMap zshCurrentShellTokens (foldr (:) [] inner)

-- Whether the token at the head of this path, which leads up from it, runs in
-- a process of its own on the way: in a subshell, a substitution, a job in
-- the background, or a pipeline that it isn't the last command of
zshRunsInSubshell :: [Token] -> Bool
zshRunsInSubshell path = any alone path || or (zipWith notLast path (drop 1 path))
  where
    alone t = case t of
        T_Subshell {} -> True
        T_DollarExpansion {} -> True
        T_Backticked {} -> True
        T_ProcSub {} -> True
        T_Backgrounded {} -> True
        T_CoProc {} -> True
        _ -> False
    notLast child parent = case parent of
        T_Pipeline _ _ commands@(_:_:_) -> getId child /= getId (last commands)
        _ -> False

-- LOCAL_OPTIONS at return determines whether changes persist. Require a
-- setup command that cannot be bypassed by an earlier explicit transfer,
-- and keep the script-wide approximation if the setting can be cleared.
zshKeepsOptionsLocal commandBuiltins body =
    case find makesLocal (zshUnconditionalCommands body) of
        Just setup ->
            let (before, after) = break ((== getId setup) . getId) own
            in not (any endsEarly before) && not (any clearsLocal after)
        Nothing -> False
  where
    own = zshOwnTokens body
    changes = zshCommandOptionChangesIn commandBuiltins
    makesLocal t = ZshSetOption "localoptions" `elem` zshCommandOptionChanges t || localEmulate t
    localEmulate t = case zshBuiltinWords t of
        Just ("emulate", args) -> any isZshEmulation (zshCommandOptionChanges t)
            && any (\arg -> 'L' `elem` arg) (takeWhile ("-" `isPrefixOf`) args)
        _ -> False
    clearsLocal t = ZshUnsetOption "localoptions" `elem` changes t
        || (any isZshEmulation (changes t) && not (localEmulate t))
    endsEarly t = case zshBuiltinWords t of
        Just (command, _) -> command `elem` ["return", "exit", "break", "continue"]
        _ -> False

isZshEmulation (ZshEmulate _) = True
isZshEmulation _ = False

-- The name and the arguments of a simple command, also after `builtin`, as in
-- `builtin emulate -L zsh`. Words that aren't literal are empty.
zshBuiltinWords t =
    case t of
        T_SimpleCommand _ _ words ->
            case map (fromMaybe "" . getLiteralString) words of
                "builtin" : name : args -> Just (name, args)
                name : args -> Just (name, args)
                [] -> Nothing
        _ -> Nothing

zshScriptOptionChanges root =
    case root of
        T_Annotation _ _ (T_Script _ (T_Literal _ shebang) _) -> zshShebangOptionChanges shebang
        T_Script _ (T_Literal _ shebang) _ -> zshShebangOptionChanges shebang
        _ -> []

-- Native zsh uses -F to disable globbing and -f to skip startup files.
-- SH_OPTION_LETTERS uses the sh/ksh spelling -f.
resolveZshGlobFlags = catMaybes . snd . mapAccumL resolve False
  where
    resolve shLetters change =
        case change of
            ZshEmulate mode -> (mode `elem` ["sh", "ksh"], Just change)
            ZshSetOption "shoptionletters" -> (True, Just change)
            ZshUnsetOption "shoptionletters" -> (False, Just change)
            ZshGlobFlag letter enabled
                | letter == (if shLetters then 'f' else 'F') ->
                    (shLetters, Just $ zshChange (not enabled) "glob")
                | otherwise -> (shLetters, Nothing)
            _ -> (shLetters, Just change)

-- #!/bin/zsh -y, #!/usr/bin/env zsh -y, or a long option like
-- #!/usr/bin/zsh --ksh-arrays, where zsh ignores - and _ in the name
zshShebangOptionChanges shebang =
    case interpreterAndArgs of
        shell : args | shellForExecutable (basename shell) == Just Zsh -> flags args
        _ -> []
  where
    interpreterAndArgs =
        case words shebang of
            env : args | basename env == "env" -> dropWhile (`elem` ["-S", "--split-string="]) args
            args -> args
    flags ws =
        case ws of
            w : more | Just name@(_:_) <- stripPrefix "--" w ->
                maybeToList (zshOptionChange True (filter (/= '-') name)) ++ flags more
            _ -> zshFlagChanges True ws

-- The option changes made by one command: setopt, unsetopt, set, emulate or
-- an assignment to the options array
-- Native zsh's `command setopt` looks for an external setopt. POSIX_BUILTINS
-- allows command to invoke builtins, so keep those changes when it may be on.
prop_zshCommandOptionChanges1 = zshOptionChanges' "builtin emulate -L zsh -o extendedglob; command setopt ksh_arrays; builtin set -e"
    == [ZshEmulate "zsh", ZshSetOption "extendedglob", ZshSetOption "errexit"]
prop_zshCommandOptionChangesPosix = hasPipefail (zshOptionsTest "setopt posix_builtins; command setopt pipe_fail")
    && not (hasPipefail (zshOptionsTest "command setopt pipe_fail"))

zshCommandOptionChangesIn commandBuiltins t =
    case t of
        T_SimpleCommand id prefix (command:args)
            | commandBuiltins && getLiteralString command == Just "command" ->
                zshCommandOptionChanges (T_SimpleCommand id prefix args)
        _ -> zshCommandOptionChanges t

zshMayRunCommandBuiltin root = any enables (zshScriptOptionChanges root) ||
    getAny (execWriter $ doAnalysis (tell . Any . any enables . zshCommandOptionChanges) root)
  where
    enables change = change `elem` [ZshSetOption "posixbuiltins", ZshEmulate "sh", ZshEmulate "ksh"]

-- Preserve the old conservative behavior for options it could already see.
-- A newly understood wrapper alone is not proof that an option is on before
-- a check that would otherwise report a fault.
zshLegacySets root = Set.fromList [name | ZshSetOption name <- changes]
  where
    changes = zshScriptOptionChanges root ++ execWriter (doAnalysis (tell . legacyChange) root)
    -- The name after `builtin` or `command` is kept twice on purpose: this is
    -- how 0.3.0 read such a command. It took the name after the wrapper, but
    -- the arguments with the name still in front, so `builtin set -e` was read
    -- as `set set -e` and set nothing. With `cmd:args`, a late `builtin set -e`
    -- would count for the whole file and hide SC2164 for a `cd` before it
    -- (prop_checkUncheckedCdZshLaterBuiltinErrexit).
    legacyChange t@(T_SimpleCommand id prefix (wrapper:cmd:args))
        | getLiteralString wrapper `elem` [Just "builtin", Just "command"] =
            zshCommandOptionChanges (T_SimpleCommand id prefix (cmd:cmd:args))
        | otherwise = zshCommandOptionChanges t
    legacyChange t = zshCommandOptionChanges t

zshCommandOptionChanges t =
    case t of
        T_SimpleCommand {} -> fromMaybe [] $ do
            (name, args) <- zshBuiltinWords t
            return $ case name of
                "setopt" -> setoptChanges True args
                "unsetopt" -> setoptChanges False args
                "set" -> zshFlagChanges True args
                "emulate" -> emulateChanges args
                _ -> []
        -- options[shwordsplit]=on
        T_Assignment _ _ "options" [index] value -> maybeToList $ do
            option <- getLiteralString index
            setting <- getLiteralString value
            optionSetting option setting
        -- options+=(shwordsplit on)
        T_Assignment _ _ "options" [] (T_Array _ elements) ->
            pairs $ map (fromMaybe "" . getLiteralString) elements
        _ -> []
  where
    pairs (option:setting:rest) = maybeToList (optionSetting option setting) ++ pairs rest
    pairs _ = []
    optionSetting option setting =
        case setting of
            "on" -> zshOptionChange True option
            "off" -> zshOptionChange False option
            _ -> Nothing
    -- setopt and unsetopt: flags, then option names. With -m the names are patterns.
    setoptChanges on args =
        let (changes, flags, names) = zshOptionFlags on args
        in changes ++ if 'm' `elem` flags then [] else mapMaybe (zshOptionChange on) names
    -- emulate [-lLR] [mode [flags...]]: zsh goes by the first letter after
    -- any r, so `emulate bash` and `emulate rksh` count. With -l it only
    -- lists options, and `emulate sh -c cmd` only applies to that command.
    emulateChanges args =
        let (leading, rest) = span (\w -> take 1 w `elem` ["-", "+"]) args
        in if any ('l' `elem`) leading then [] else
            case rest of
                mode:flags | "-c" `notElem` flags ->
                    maybeToList (emulation mode) ++ zshFlagChanges True flags
                _ -> []
    emulation mode =
        case dropWhile (== 'r') (map toLower mode) of
            c:_ | c `elem` "sb" -> Just $ ZshEmulate "sh"
            'k':_ -> Just $ ZshEmulate "ksh"
            'c':_ -> Just $ ZshEmulate "csh"
            'z':_ -> Just $ ZshEmulate "zsh"
            _ -> Nothing

-- The leading flag words of set and setopt: -aefFy, +y, -o name, +o name and
-- clusters like -eo name. Stops at --, -, -A (an array assignment) or the
-- first other word, since set's other words are positional parameters.
zshFlagChanges on args =
    let (changes, _, _) = zshOptionFlags on args in changes

-- Also return the parsed flag letters and the remaining operands for setopt.
zshOptionFlags on args =
    case args of
        "--" : rest -> ([], [], rest)
        ((c:letters@(_:_)):rest) | c `elem` "-+" ->
            let turnOn = (c == '-') == on
                letterChanges = concatMap (letterChange turnOn) letters
                continue extra more =
                    let (changes, flags, names) = zshOptionFlags on more
                    in (letterChanges ++ extra ++ changes, letters ++ flags, names)
            in case () of
                _ | 'A' `elem` letters -> (letterChanges, letters, [])
                _ | 'o' `elem` letters ->
                    case rest of
                        name:more -> continue (maybeToList $ zshOptionChange turnOn name) more
                        [] -> (letterChanges, letters, [])
                _ -> continue [] rest
        _ -> ([], [], args)
  where
    letterChange on 'a' = [zshChange on "allexport"]
    letterChange on 'e' = [zshChange on "errexit"]
    letterChange on 'u' = [zshChange (not on) "unset"]
    letterChange on 'y' = [zshChange on "shwordsplit"]
    letterChange on c | c `elem` "fF" = [ZshGlobFlag c on]
    letterChange _ _ = []

-- A name can have "no" in front to mean the opposite, as in noshwordsplit,
-- though some options start with no themselves, like nomatch
zshOptionChange on rawName =
    let name = map toLower $ filter (/= '_') rawName in
    case stripPrefix "no" name of
        _ | null name -> Nothing
        _ | name `elem` knownOptions -> Just $ zshChange on name
        Just rest | rest `elem` knownOptions -> Just $ zshChange (not on) rest
        _ -> Just $ zshChange on name
  where
    knownOptions = ["shwordsplit", "globsubst", "ksharrays", "multios", "extendedglob", "localoptions",
                    "allexport", "errexit", "glob", "pipefail", "shoptionletters", "globassign", "equals",
                    "unset", "posixbuiltins"]

zshChange on name = if on then ZshSetOption name else ZshUnsetOption name

-- zsh: whether the script turns an option on anywhere, also locally in a
-- function, as in `setopt localoptions extendedglob`
prop_setsZshOptionAnywhere1 = setsZshOptionAnywhere "extendedglob" (root "f() { emulate -L zsh -o extendedglob; }")
    && setsZshOptionAnywhere "extendedglob" (root "g() { setopt localoptions EXTENDED_GLOB; }")
    && not (setsZshOptionAnywhere "extendedglob" (root "setopt ksharrays; unsetopt extendedglob"))
  where root = fromJust . prRoot . pScript . ("#!/bin/zsh\n" ++)
setsZshOptionAnywhere option root =
    ZshSetOption option `elem` zshOptionsInCommands root

zshOptionsInCommands root = execWriter (doAnalysis (tell . changes) root)
  where
    changes = zshCommandOptionChangesIn (zshMayRunCommandBuiltin root)

-- The option changes in all commands except the ones in a function that
-- keeps its options local
prop_zshOptionsOutsideLocalScopes1 =
    zshOptionsOutsideLocalScopes (root "f() { setopt localoptions pipefail; }; g() { emulate -L zsh; set -e; }; (set -a); h() { setopt errexit; }; () { setopt local_options all_export; }")
        == [ZshSetOption "allexport", ZshSetOption "errexit"]
  where root = fromJust . prRoot . pScript . ("#!/bin/zsh\n" ++)
zshOptionsOutsideLocalScopes root = go False root
  where
    commandBuiltins = zshMayRunCommandBuiltin root
    go local t =
        case t of
            -- A named function can outlive the function that defined it.
            T_Function _ _ _ _ body -> go (zshKeepsOptionsLocal commandBuiltins body) body
            T_AnonymousFunction _ _ body -> go (local || zshKeepsOptionsLocal commandBuiltins body) body
            OuterToken _ inner ->
                [change | not local, change <- zshCommandOptionChangesIn commandBuiltins t]
                ++ concatMap (go local) (foldr (:) [] inner)

-- zsh: the functions that keep the options below local and turn them on,
-- with those changes, and the functions of the
-- script that they call, which run with the same options, as in
-- `f() { setopt localoptions pipefail; g; }; g() { cmd | grep -q x; }`.
-- A called function that runs emulate starts from that mode's options, so it
-- is left out, and so are the functions that only it calls.
zshLocalOptionScopesOf :: Token -> Map.Map Id [ZshOptionChange]
zshLocalOptionScopesOf root =
    Map.fromListWith (++) $ concat
        [(id, changes) : [(called, changes) | called <- reached body] | (id, body, changes) <- scopes]
  where
    commandBuiltins = zshMayRunCommandBuiltin root
    scopes = [(id, body, changes) | (id, body) <- execWriter (doAnalysis (tell . localScope) root),
                                    let changes = filter checked $ concatMap
                                            (zshCommandOptionChangesIn commandBuiltins) (zshOwnTokens body),
                                    not (null changes)]
    localScope t =
        case t of
            T_Function id _ _ _ body | zshKeepsOptionsLocal commandBuiltins body -> [(id, body)]
            T_AnonymousFunction id _ body | zshKeepsOptionsLocal commandBuiltins body -> [(id, body)]
            _ -> []
    -- The options that checks ask about at a token, with hasErrexitAt and the like
    checked change = change `elem` map ZshSetOption ["errexit", "pipefail", "allexport", "ksharrays"]
    -- The functions of the script by name, but not the ones that run emulate
    functions = Map.fromListWith (++) . execWriter $ doAnalysis (tell . function) root
    function t =
        case t of
            T_Function id _ _ name body | not (startsWithEmulate body) -> [(name, [(id, calls body)])]
            _ -> []
    -- A reset later in the body cannot discard the options at entry.
    startsWithEmulate body =
        let first = case body of T_BraceGroup _ commands -> listToMaybe commands; _ -> Just body
        in maybe False (any isZshEmulation . zshCommandOptionChanges) (first >>= zshDirectSimpleCommand)
    calls body = Set.toList . Set.fromList $
        mapMaybe directName (zshOwnTokens body)
    directName (T_SimpleCommand _ _ (word:_)) = getLiteralString word
    directName _ = Nothing
    -- The Ids of the functions that a body calls, directly or through others
    reached body = go Set.empty (calls body)
      where
        go _ [] = []
        go seen (name:rest)
            | name `Set.member` seen = go seen rest
            | otherwise =
                let found = Map.findWithDefault [] name functions
                in map fst found ++ go (Set.insert name seen) (concatMap snd found ++ rest)

-- zsh: whether a function around the token keeps its options local and
-- turns this option on, or is called from such a function, as in
-- `f() { setopt localoptions errexit; cd x; }`
zshSetsLocallyAt :: Parameters -> String -> Token -> Bool
zshSetsLocallyAt params option t =
    not (Map.null scopes) && inScope (NE.toList $ getPath (parentMap params) t)
  where
    scopes = zshLocalOptionScopes params
    inScope (token:rest) = setsHere token || case token of
        T_Function {} -> False
        _ -> inScope rest
    inScope [] = False
    setsHere token = maybe False (ZshSetOption option `elem`) $ Map.lookup (getId token) scopes

-- Whether errexit, pipefail or allexport is on at a token: set for the whole
-- script, or in a zsh function around the token that keeps its options local
hasErrexitAt params t = hasErrexit params || zshSetsLocallyAt params "errexit" t
hasPipefailAt params t = hasPipefail params || zshSetsLocallyAt params "pipefail" t
hasAllexportAt params t = hasAllexport params || zshSetsLocallyAt params "allexport" t

prop_zshLocalOptions1 =
    not (hasPipefail params) && not (hasErrexit params) && not (hasAllexport params)
    && hasPipefailAt params inF && hasErrexitAt params inF && hasAllexportAt params inF
    && not (hasPipefailAt params outside) && not (hasErrexitAt params outside)
  where
    params = zshOptionsTest "f() { setopt local_options pipe_fail err_exit all_export; inside; }\noutside"
    named name = head [t | t <- Map.elems (idMap params), getCommandName t == Just name]
    inF = named "inside"
    outside = named "outside"
prop_zshLocalOptions2 =
    hasErrexit (zshOptionsTest "f() { setopt err_exit; }")
    && hasPipefail (zshOptionsTest "f() { [[ -n $x ]] && setopt pipe_fail; }")
    && not (hasErrexit (zshOptionsTest "f() { emulate -LR zsh -o err_exit; }"))
    && not (hasErrexit (zshOptionsTest "f() { builtin emulate -L zsh; set -e; }"))
prop_zshLocalOptionsAtReturn =
    all (hasPipefail . zshOptionsTest)
        ["f() { setopt local_options pipe_fail; unsetopt local_options; }; f",
         "f() { setopt pipe_fail; if cond; then return; fi; setopt local_options; }; f",
         "f() { setopt local_options; g() { setopt pipe_fail; }; }; f; g"]
    && not (hasPipefail (zshOptionsTest "f() { setopt pipe_fail; setopt local_options; }; f"))
-- Inherited options can be absent after an initial emulation reset.
prop_zshLocalOptions3 =
    hasPipefailAt params (named "inG") && hasErrexitAt params (named "inH")
    && not (hasPipefailAt params (named "inK")) && not (hasPipefailAt params (named "inL"))
    && not (hasPipefailAt params (named "outside")) && not (hasPipefail params)
  where
    params = zshOptionsTest $ unlines [
        "f() { setopt localoptions pipefail errexit; g; }",
        "g() { inG; h; }",
        "h() { inH; g; }",
        "k() { emulate -L zsh; inK; l; }",
        "l() { inL; }",
        "f2() { setopt localoptions pipefail; k; }",
        "outside"]
    named name = head [t | t <- Map.elems (idMap params), getCommandName t == Just name]

prop_zshGeneralOptions1 = hasAllexport params && hasErrexit params && hasPipefail params
  where params = zshOptionsTest "setopt ALL_EXPORT ERR_EXIT PIPE_FAIL"
prop_zshGeneralOptions2 = all (not . hasPipefail . zshOptionsTest)
    ["set -o vi", "set +o pipefail", "setopt +o pipefail", "unsetopt PIPE_FAIL", "shopt -s pipefail",
     "set -o vi pipefail", "emulate -l sh -o pipefail", "emulate sh -o pipefail -c 'true'"]
prop_zshGeneralOptions3 = all (hasPipefail . zshOptionsTest)
    ["set -eo PIPE_FAIL", "unsetopt no_pipe_fail", "emulate -L zsh -o PIPE_FAIL"]
prop_zshGeneralOptions4 = all (hasNoglob . zshOptionsTest)
    ["unsetopt GLOB", "setopt NO_GLOB", "set +o GLOB", "set -F", "emulate sh; set -f",
     "setopt SH_OPTION_LETTERS; set -f"]
prop_zshGeneralOptions5 = all (not . hasNoglob . zshOptionsTest)
    ["set -f", "set +F", "set -- -F", "unsetopt NO_GLOB", "emulate ksh; emulate zsh; set -f",
     "f() { emulate -L sh; set -f; }"]
prop_zshGeneralOptions6 =
    hasErrexit (params "#!/bin/zsh -e\ntrue")
    && hasPipefail (params "#!/usr/bin/env -S zsh5 --pipe-fail\ntrue")
    && not (hasNoglob (params "#!/bin/zsh -f\ntrue"))
    && hasZshExtendedGlob (params "#!/bin/zsh --extended-glob\ntrue")
  where params = makeParameters . defaultSpec . pScript
zshOptionsTest = makeParameters . defaultSpec . pScript . ("#!/bin/zsh\n" ++)

-- Whether the script starts with a #! line
hasShebang root =
    case root of
        T_Annotation _ _ (T_Script _ (T_Literal _ shebang) _) -> not (null shebang)
        T_Script _ (T_Literal _ shebang) _ -> not (null shebang)
        _ -> False

-- zsh: an autoloaded function file can start with a #! line for editors and
-- still run as a function, with the options of the shell that calls it. Such
-- a file defines the function of its own name and ends by calling it with its
-- arguments, `name() { ... }; name "$@"`, so that it works whether zsh runs
-- the file as the function's body or as code that defines the function. A
-- script that ends with `main "$@"` isn't one. This is that last command. A
-- script named after its main function has the same form, so the form alone
-- says nothing about how the file runs: see zshNeedsSession.
prop_zshAutoloadSelfCall1 = isJust . zshAutoloadSelfCall "sections/sz::python" $
    autoloadTestRoot "#!/usr/bin/env zsh\nfunction sz::python {\n  true\n}\nsz::python \"$@\""
prop_zshAutoloadSelfCall2 = isJust . zshAutoloadSelfCall "+vi-hg" $
    autoloadTestRoot "#!/bin/zsh\n+vi-hg() { ret=1; }\n\n# call it\n+vi-hg \"${@}\"\n"
prop_zshAutoloadSelfCall3 = not $ any (isJust . uncurry zshAutoloadSelfCall) [
    ("tool", autoloadTestRoot "#!/bin/zsh\nmain() { true; }\nmain \"$@\""),
    ("tool", autoloadTestRoot "#!/bin/zsh\ntool \"$@\""),
    ("tool", autoloadTestRoot "#!/bin/zsh\ntool() { true; }\ntool \"$@\"\nexit 0"),
    ("tool", autoloadTestRoot "#!/bin/zsh\ntool() { true; }\ntool"),
    ("tool", autoloadTestRoot "#!/bin/zsh\nf() { tool() { true; }; }\ntool \"$@\"")
    ]
autoloadTestRoot = fromJust . prRoot . pScript
zshAutoloadSelfCall :: String -> Token -> Maybe Id
zshAutoloadSelfCall filename root = do
    T_Script _ _ statements <- return $ unannotated root
    lastStatement : _ <- return $ reverse statements
    T_SimpleCommand id [] [command, argument] <- return $ unwrapped lastStatement
    let name = takeFileName filename
    guard $ getLiteralString command == Just name && passesArguments argument
    guard $ any (definesFunction name . unwrapped) statements
    return id
  where
    unannotated t = case t of
        T_Annotation _ _ x -> unannotated x
        _ -> t
    unwrapped t = case t of
        T_Annotation _ _ x -> unwrapped x
        T_Pipeline _ [] [x] -> unwrapped x
        T_Redirecting _ [] x -> unwrapped x
        _ -> t
    passesArguments word = case word of
        T_NormalWord _ [T_DoubleQuoted _ [T_DollarBraced _ _ l]] -> getLiteralString l == Just "@"
        T_NormalWord _ [T_DollarBraced _ _ l] -> getLiteralString l == Just "@"
        _ -> False
    definesFunction name t = case t of
        T_Function _ _ _ function _ -> function == name
        _ -> False

-- zsh: the words that can name the command that a simple command runs, each
-- with the words after it: the first one, and the next one after a precommand
-- modifier or an option of one, as in `noglob typeset -a name`. The command
-- after nocorrect or time is a token of its own. A name that isn't written
-- out is Nothing.
zshNamedCommands :: [Token] -> [(Maybe String, [Token])]
zshNamedCommands commandWords = case commandWords of
    w : rest | maybe False (\s -> s `elem` precommands || "-" `isPrefixOf` s) (getLiteralString w) ->
        (getLiteralString w, rest) : zshNamedCommands rest
    w@(T_NormalWord {}) : rest -> [(getLiteralString w, rest)]
    _ -> []
  where
    precommands = "command" : "exec" : "time" : zshPrecommandModifiers

-- Whether a simple command runs one of these commands, and its arguments
zshRunning :: [String] -> Token -> Maybe (String, [Token])
zshRunning names t = case t of
    T_SimpleCommand _ _ commandWords ->
        listToMaybe [(c, args) | (Just c, args) <- zshNamedCommands commandWords, c `elem` names]
    _ -> Nothing

-- zsh has many ways to change what a later command does without a command
-- that says so where a check would look: an option named by a pattern or a
-- variable, emulate, the tables of options, functions and aliases, eval, an
-- alias, a trap, a style with code, the prompt of XTRACE. The functions from
-- here to zshKeepsSessionGlob ask about them. They take all the tokens of a
-- file, at any depth: a subshell that sets an option and then calls a
-- function changes what that function does too.
zshTokensOf = Map.elems . idMap . zshOptionsTest

-- The text of a word, or of a piece of one, as zsh reads it: with the
-- escapes of $'..' decoded, as getLiteralString does for the words that are
-- written out. An expansion stays what oversimplify makes of it.
zshText :: Token -> String
zshText t = case t of
    T_DollarSingleQuoted _ s -> fromMaybe s (getLiteralString t)
    T_NormalWord _ parts -> concatMap zshText parts
    T_DoubleQuoted _ parts -> concatMap zshText parts
    _ -> concat (oversimplify t)

-- Every setopt, unsetopt and set, also behind noglob and the like, says in
-- plain words what it changes: its words (for set, the ones before --) are
-- literal, and no option word has an m, with which setopt takes patterns, or
-- a y, the letter of SH_WORD_SPLIT.
prop_zshOptionCommandsArePlain1 = all (zshOptionCommandsArePlain . zshTokensOf) [
    "setopt localoptions EXTENDED_GLOB", "set -e -o pipefail", "set -- $argv", "builtin unsetopt beep",
    "print setopt $x", "f() { emulate -L zsh; setopt nullglob; }"]
prop_zshOptionCommandsArePlain2 = not $ any (zshOptionCommandsArePlain . zshTokensOf) [
    "setopt $options", "setopt -m 'sh*'", "unsetopt -m x", "noglob setopt $x", "- setopt -y", "set $flags",
    "f() { ( command set -y ) }", "setopt {a,b}", "set +y"]
zshOptionCommandsArePlain :: [Token] -> Bool
zshOptionCommandsArePlain = all plain
  where
    plain t = case zshRunning ["setopt", "unsetopt", "set"] t of
        Just (command, args) -> all (maybe False plainWord . getLiteralString) $
            if command == "set" then takeWhile ((/= Just "--") . getLiteralString) args else args
        Nothing -> True
    plainWord s = not (take 1 s `elem` ["-", "+"] && any (`elem` "my") s)

-- Whether a piece of the file's text names one of these options, in any
-- case, with or without _ and -, and also as a part of a word: in
-- noshwordsplit, in -oshwordsplit, in a string for eval, in an alias, in the
-- #! line. A name can be written in pieces, as in sh"word"split, and with
-- the escapes of $'..', as in $'sh\x77ordsplit'.
prop_zshMentionsOption3 = all (zshMentionsOption ["shwordsplit"] . zshTokensOf) [
    "noglob setopt $'sh\\x77ordsplit'", "k=$'SH_\\u0057ORD_SPLIT'", "x=\"a\"$'sh\\167ord'split"]
    && not (zshMentionsOption ["shwordsplit"] $ zshTokensOf "print $'sh\\\\x77ordsplit'")
prop_zshMentionsOption1 = all (zshMentionsOption ["shwordsplit"] . zshTokensOf) [
    "setopt SH_WORD_SPLIT", "set -oshwordsplit", "unsetopt no_sh_word_split", "alias x='setopt shwordsplit'",
    "setopt sh\"word\"split", "f() { ( noglob setopt shwordsplit ) }", "x=\"setopt ShWordSplit now\""]
    && zshMentionsOption ["shwordsplit"]
        (Map.elems . idMap . makeParameters . defaultSpec $ pScript "#!/bin/zsh --sh-word-split\ntrue")
prop_zshMentionsOption2 = not $ any (zshMentionsOption ["shwordsplit", "globsubst"] . zshTokensOf) [
    "setopt localoptions extendedglob", "print -r -- $words", "# setopt shwordsplit\ntrue", "split=$sh"]
zshMentionsOption :: [String] -> [Token] -> Bool
zshMentionsOption options = any mentions
  where
    mentions t = case t of
        T_Literal _ s -> named s
        T_SingleQuoted _ s -> named s
        T_DollarSingleQuoted {} -> named (zshText t)
        T_Glob _ s -> named s
        T_UnparsedIndex _ _ s -> named s
        TA_Variable _ s _ -> named s
        T_NormalWord {} -> named (zshText t)
        T_DoubleQuoted {} -> named (zshText t)
        _ -> False
    named s =
        let text = map toLower $ filter (`notElem` "_-\\") s
        in any (`isInfixOf` text) options

-- Whether the file may assign to one of these parameters in some way: with
-- an assignment, in an expansion that assigns, as the variable of a loop, in
-- arithmetic, as a word of a command (read, typeset, print -v and set -A
-- take names), or with a subscript in a piece of text, as in
-- read 'functions[name]', also when the name is spelled with the escapes of
-- $'..'. An expansion that only reads it doesn't count.
prop_zshMayAssign3 = all (zshMayAssign ["options"] . zshTokensOf) [
    "typeset -g $'opti\\x6fns['$k']=on'", "read $'opti\\x6fns['$k']' <<< on", "n=$'opti\\x6fns'"]
prop_zshMayAssign1 = all (zshMayAssign ["functions", "options"] . zshTokensOf) [
    "functions[x]=y", "options+=(a on)", "read -r 'functions[x]'", "typeset -g 'options[a]=on'",
    ": ${functions[x]::=y}", ": ${(A)options::=a on}", "set -A options a on", "for options in a; do :; done",
    "n='functions[x]'", "typeset -n ref=options", "(( options[a] = 1 ))", "print -v \"functions[$n]\" x",
    ": ${${functions[x]::=y}}"]
prop_zshMayAssign2 = not $ any (zshMayAssign ["functions", "options"] . zshTokensOf) [
    "setopt LOCAL_OPTIONS", "setopt localoptions", "my_functions[x]=y", "print $my_options[x]",
    "print 'usage: tool [options]'", "print ${functions_dir}/x", "print -- --options", "print options:",
    "(( $+functions[x] )) || return", "print ${(k)options} $options[a] \"${functions[x]}\"", "cd functions/x",
    "[[ -n ${functions[x]:-} ]]"]
zshMayAssign :: [String] -> [Token] -> Bool
zshMayAssign names tokens = any assigns tokens
  where
    assigns t = case t of
        T_Assignment _ _ name _ _ -> name `elem` names
        T_DollarBraced _ _ l -> let text = concat (oversimplify l) in '=' `elem` text && wholeName ' ' text
        TA_Variable _ name _ -> name `elem` names
        T_ForIn _ variables _ _ -> any (`elem` names) variables
        T_SelectIn _ variable _ _ -> variable `elem` names
        T_Literal id s -> not (Set.member id reads) && subscripted ' ' s
        T_SingleQuoted _ s -> subscripted ' ' s
        T_DollarSingleQuoted {} -> subscripted ' ' (zshText t)
        T_NormalWord id _ -> not (Set.member id reads) && maybe False namedBy (getLiteralString t)
        _ -> False
    -- The text of the expansions that only read
    reads = Set.fromList $ concat
        [getId l : map getId parts
        | T_DollarBraced _ _ l@(T_NormalWord _ parts) <- tokens, '=' `notElem` concat (oversimplify l)]
    -- A word that is one of the names, alone or with a subscript or an =
    namedBy s =
        let (name, rest) = span isVariableChar s
        in name `elem` names && (null rest || take 1 rest `elem` ["[", "="] || "+=" `isPrefixOf` rest)
    -- One of the names, not as a part of a longer name
    wholeName before s = case s of
        c : rest -> not (isVariableChar before) && any (startsWhole s) names || wholeName c rest
        [] -> False
    startsWhole s n = n `isPrefixOf` s && not (any isVariableChar . take 1 $ drop (length n) s)
    -- One of the names with a subscript
    subscripted before s = case s of
        c : rest -> not (isVariableChar before) && any (\n -> (n ++ "[") `isPrefixOf` s) names
            || subscripted c rest
        [] -> False

-- A command whose name isn't written out can be any command
zshHasUnnamedCommand :: [Token] -> Bool
zshHasUnnamedCommand = any unnamed
  where
    unnamed t = case t of
        T_SimpleCommand _ _ commandWords -> any (isNothing . fst) (zshNamedCommands commandWords)
        _ -> False

-- A function name that isn't plain text. zsh takes quotes and backslashes
-- away and expands the rest, so the name that it defines can't be read here,
-- as in function "TRAPDEBUG" { ..; }. In function -T name { ..; } the first
-- word is an option.
zshOddName :: String -> Bool
zshOddName name = "-" `isPrefixOf` name || any (`elem` "\"'\\$`{}*?[]~=") name
zshOddFunctionName :: Token -> Bool
zshOddFunctionName t = case t of
    T_Function _ _ _ name _ -> zshOddName name
    _ -> False

-- An alias command that may define an alias: one with a word that has an =,
-- that starts with - or +, or that isn't written out. `alias name` only
-- lists.
zshDefinesAlias :: Token -> Bool
zshDefinesAlias t = case zshRunning ["alias"] t of
    Just (_, args) -> any (maybe True (\s -> '=' `elem` s || take 1 s `elem` ["-", "+"]) . getLiteralString) args
    Nothing -> False

-- The names of the functions and aliases of the file, with the later names
-- of the definitions that have several
zshDefinedNames :: Parameters -> Set.Set String
zshDefinedNames params = Set.union (definedNames params) (Set.fromList $ zshOtherFunctionNames params)

-- zsh: does this file call a function that it neither defines nor loads?
-- Names like _foo, .foo, +foo and foo::bar are functions by convention, where
-- .venv/bin/tool is a path. Run on its own, the file would fail at the first
-- of them with "command not found", so it's written for a shell that has
-- them. Only a command that is the name itself counts as the call: command
-- _foo looks for a program. And the file must not be able to get the
-- function itself: with source, autoload or eval, also behind noglob and the
-- like, with functions -u or typeset -fu, with emulate -c, through a command
-- whose name isn't written out, with alias or hash, through the tables of
-- functions and aliases, or in a definition whose name isn't plain text.
prop_zshNeedsSession1 = zshNeedsSessionTest "f() { ns::helper; }\nf \"$@\""
prop_zshNeedsSession2 = not $ zshNeedsSessionTest "ns::helper() { true; }\nf() { ns::helper; }\nf \"$@\""
prop_zshNeedsSession3 = not $ any zshNeedsSessionTest [
    "source lib.zsh\nf() { ns::helper; }\nf \"$@\"",
    "autoload -Uz ns::helper\nf() { ns::helper; }\nf \"$@\"",
    "eval \"$(tool init)\"\nf() { ns::helper; }\nf \"$@\"",
    "f() { helper; print done; }\nf \"$@\"",
    "f() { .venv/bin/python -V; _build/run; }\nf \"$@\""]
prop_zshNeedsSession4 = not $ any zshNeedsSessionTest [
    "f() { command ns::helper; }\nf \"$@\"",
    "f() { builtin ns::helper; }\nf \"$@\"",
    "noglob source lib.zsh\nf() { ns::helper; }\nf \"$@\"",
    "functions -u ns::helper\nf() { ns::helper; }\nf \"$@\"",
    "typeset -fu ns::helper\nf() { ns::helper; }\nf \"$@\"",
    "functions[ns::helper]='true'\nf() { ns::helper; }\nf \"$@\"",
    "function \"ns::helper\" { true; }\nf() { ns::helper; }\nf \"$@\"",
    "function other ns::helper { true; }\nf() { ns::helper; }\nf \"$@\"",
    "other ns::helper () { true; }\nf() { ns::helper; }\nf \"$@\"",
    "alias $name=true\nf() { ns::helper; }\nf \"$@\"",
    "hash ns::helper=/bin/true\nf() { ns::helper; }\nf \"$@\"",
    "f() { ns::helper; $loader; }\nf \"$@\"",
    "emulate zsh -c 'source lib.zsh'\nf() { ns::helper; }\nf \"$@\""]
prop_zshNeedsSession5 = all zshNeedsSessionTest [
    "f() { (( $+functions[ns::other] )) && ns::helper; }\nf \"$@\"",
    "typeset -ag hooks_{a,b}_functions\nf() { local dir=$1; typeset -g \"$2\"=\"$dir\"; ns::helper; }\nf \"$@\""]
prop_zshNeedsSession6 =
    zshNeedsSessionTest "alias run-help > /dev/null && unalias run-help\nf() { ns::helper; }\nf \"$@\""
    && not (zshNeedsSessionTest "alias -g ns::helper=true\nf() { ns::helper; }\nf \"$@\"")
zshNeedsSessionTest = zshNeedsSession . zshOptionsTest
zshNeedsSession :: Parameters -> Bool
zshNeedsSession params = any fromOutside called && not getsThemItself
  where
    tokens = Map.elems (idMap params)
    defined = zshDefinedNames params
    called = [name | T_SimpleCommand _ _ (word : _) <- tokens, Just name <- [getLiteralString word]]
    getsThemItself = zshHasUnnamedCommand tokens
        || any (isJust . zshRunning loaders) tokens || any zshDefinesAlias tokens
        || any marksFunctions tokens
        || zshMayAssign ["functions", "aliases", "galiases", "saliases", "dis_functions", "dis_aliases"] tokens
        || any zshOddFunctionName tokens || any zshOddName (zshOtherFunctionNames params)
    loaders = ["source", ".", "autoload", "eval", "emulate", "hash", "functions"]
    -- typeset -fu name is autoload, and an option that isn't written out can
    -- be it. A word with an = or one that starts with other text isn't an
    -- option.
    marksFunctions t = case zshRunning ["typeset", "declare", "local"] t of
        Just (_, args) -> any functionOption args
        Nothing -> False
    functionOption arg = case arg of
        T_NormalWord _ parts | any (elem '=') [s | T_Literal _ s <- parts] -> False
        T_NormalWord _ (T_Literal _ (c : _) : _) | c `notElem` "-+" -> False
        T_NormalWord {} -> maybe True (\s -> take 1 s `elem` ["-", "+"] && 'f' `elem` s) (getLiteralString arg)
        _ -> False
    fromOutside name =
        (take 1 name `elem` ["_", ".", "+"] && any isAlpha (take 1 $ drop 1 name) || "::" `isInfixOf` name)
            && '/' `notElem` name && not (Set.member name defined)

-- zsh: nothing in the file can take EXTENDED_GLOB or globbing away from the
-- shell that it runs in without zshOptionsInCommands reading it. The file has
-- no emulate in any form, its setopt, unsetopt and set commands say in plain
-- words what they change, none of them is for GLOB, the option isn't named
-- (a file that turns it on is asked about before this), nothing can assign
-- to the options table, nothing is disabled, and the #! line is zsh's,
-- without an emulation or NO_GLOB.
prop_zshKeepsSessionGlob1 = all (zshKeepsSessionGlob . zshOptionsTest) [
    "setopt localoptions nullglob; set -- a b; print -l *(N)", "f() { set -e; unsetopt beep; }",
    "(( $+options[kshglob] )) && setopt KSH_GLOB"]
prop_zshKeepsSessionGlob2 = not $ any (zshKeepsSessionGlob . zshOptionsTest) [
    "noglob unsetopt extendedglob", "unsetopt -m 'extended*'", "unsetopt $option", "emulate -L $mode",
    "noglob emulate -L zsh", "setopt localoptions noglob", "set -F", "set -o noglob", "unsetopt glob",
    "disable -p '#'", "options[extendedglob]=off", "read -r 'options[glob]' <<< off", "emulate zsh -c 'true'"]
prop_zshKeepsSessionGlob3 = not $ any (zshKeepsSessionGlob . makeParameters . defaultSpec . pScript) [
    "#!/bin/zsh --emulate sh\ntrue", "#!/usr/bin/env -S zsh --emulate=ksh\ntrue", "#!/bin/sh\ntrue",
    "#!/bin/zsh -F\ntrue", "#!/bin/zsh --no-glob\ntrue"]
prop_zshKeepsSessionGlob4 = all (zshKeepsSessionGlob . makeParameters . defaultSpec . pScript) [
    "#!/bin/zsh -f\ntrue", "#!/usr/bin/env zsh\ntrue"]
zshKeepsSessionGlob :: Parameters -> Bool
zshKeepsSessionGlob params =
    not (any emulates tokens)
        && zshOptionCommandsArePlain tokens
        && not (zshMentionsOption ["extendedglob"] tokens)
        && not (any turnsGlobOff tokens)
        && not (zshMayAssign ["options"] tokens)
        && not (any (isJust . zshRunning ["disable"]) tokens)
        && plainShebang
  where
    tokens = Map.elems (idMap params)
    emulates t = case t of
        T_NormalWord {} -> getLiteralString t == Just "emulate"
        _ -> False
    turnsGlobOff t = case zshRunning ["setopt", "unsetopt", "set"] t of
        Just (_, args) -> any (maybe False globWord . getLiteralString) args
        Nothing -> False
    -- glob, noglob and no_glob, -F, and -f, which is NO_GLOB with sh's letters
    globWord s =
        let name = map toLower $ filter (/= '_') s
        in name `elem` ["glob", "noglob"]
            || take 1 s `elem` ["-", "+"] && (any (`elem` "fF") s || "glob" `isSuffixOf` name)
    plainShebang = case zshShebangWords (rootNode params) of
        shell : args -> shellForExecutable (basename shell) == Just Zsh
            && not (any (\s -> "--emulate" `isPrefixOf` s || shebangGlobOff s) args)
        [] -> False
    -- -F, --no-glob and -o noglob. Here -f is NO_RCS.
    shebangGlobOff s = map toLower (filter (`notElem` "_-") s) `elem` ["glob", "noglob"]
        || take 1 s `elem` ["-", "+"] && take 2 s /= "--" && 'F' `elem` s

-- The interpreter of the #! line and its arguments, after env
zshShebangWords :: Token -> [String]
zshShebangWords root = case root of
    T_Annotation _ _ inner -> zshShebangWords inner
    T_Script _ (T_Literal _ shebang) _ -> case words shebang of
        env : args | basename env == "env" -> dropWhile (`elem` ["-S", "--split-string="]) args
        args -> args
    _ -> []

-- zsh: does the script turn on an option that makes unquoted expansions act
-- like in sh or ksh, as in `setopt shwordsplit` or `emulate sh`?
prop_containsZshShCompatibility1 = containsZshShCompatibility' "setopt local_options SH_WORD_SPLIT"
prop_containsZshShCompatibility2 = containsZshShCompatibility' "emulate -L ksh"
prop_containsZshShCompatibility3 = containsZshShCompatibility' "set -o globsubst"
prop_containsZshShCompatibility4 = not $ containsZshShCompatibility' "setopt noshwordsplit no_ksh_arrays"
prop_containsZshShCompatibility5 = not $ containsZshShCompatibility' "emulate -L zsh; unsetopt shwordsplit"
prop_containsZshShCompatibility6 = not $ containsZshShCompatibility' "f() { (( x )) && setopt ksh_arrays; }"
prop_containsZshShCompatibility7 = not $ containsZshShCompatibility' "() { emulate -L sh; }"
prop_containsZshShCompatibility8 = all containsZshShCompatibility' ["emulate bash", "emulate -L ksh93", "unsetopt noshwordsplit", "set -y", "options[shwordsplit]=on", "emulate -L zsh -o shwordsplit", "emulate csh", "setopt -y", "set -eo shwordsplit"]
prop_containsZshShCompatibility9 = not $ containsZshShCompatibility' "emulate sh -c 'true'"
prop_containsZshShCompatibility10 = not $ containsZshShCompatibility' "set -o noshwordsplit; options[shwordsplit]=off; unsetopt shwordsplit"
prop_containsZshShCompatibility11 = not $ containsZshShCompatibility' "set -- -y; (setopt shwordsplit); setopt nomultios"
containsZshShCompatibility' = containsZshShCompatibility . fromJust . prRoot . pScript . ("#!/bin/zsh\n" ++)
containsZshShCompatibility root = any turnsOn $ zshOptionChanges root
  where
    turnsOn c =
        case c of
            ZshSetOption o -> o `elem` ["shwordsplit", "globsubst", "ksharrays"]
            ZshEmulate e -> e `elem` ["sh", "ksh", "csh"]
            _ -> False

-- The script-wide heuristic deliberately ignores local changes. For a new
-- suppression, also retain warnings in a scope that can turn splitting on.
zshLocalCompatibilityScopes params root =
    Set.fromList . execWriter $ doAnalysis collect root
  where
    commandBuiltins = zshMayRunCommandBuiltin root
    collect t = when (any changesExpansion $ zshCommandOptionChangesIn commandBuiltins t) $
        tell $ map getId . take 1 . filter scoped $ getPathList t
    getPathList = NE.toList . getPath (parentMap params)
    changesExpansion change = case change of
        ZshSetOption option -> option `elem` expansionOptions
        ZshUnsetOption option -> hasZshShCompatibility params && option `elem` expansionOptions
        ZshEmulate mode -> mode `elem` ["sh", "ksh", "csh"]
            || hasZshShCompatibility params && mode == "zsh"
        _ -> False
    expansionOptions = ["shwordsplit", "globsubst", "ksharrays"]
    scoped t = case t of
        T_Function {} -> True
        T_AnonymousFunction {} -> True
        T_Subshell {} -> True
        T_DollarExpansion {} -> True
        T_DollarBraceCommandExpansion {} -> True
        T_Backticked {} -> True
        T_ProcSub {} -> True
        T_Backgrounded {} -> True
        _ -> False

zshMayChangeExpansionAt params =
    any (`Set.member` zshCompatibilityScopes params) . fmap getId . getPath (parentMap params)

-- Straight-line literal assignments immediately before this statement. Stop
-- at an intervening command, since it could mutate even a local in zsh.
zshPriorLiteralValues params token =
    case find isPipeline . NE.toList $ getPath (parentMap params) token of
        Just statement -> Map.fromListWith (\_ nearer -> nearer) (values statement)
        Nothing -> Map.empty
  where
    isPipeline T_Pipeline {} = True
    isPipeline _ = False
    values statement = fromMaybe [] $ do
        earlier <- Map.lookup (getId statement) (zshPriorStatements params)
        T_Pipeline _ [] [T_Redirecting _ [] (T_SimpleCommand _ bindings [])] <- return earlier
        guard $ not (null bindings)
        constants <- mapM binding bindings
        return $ reverse constants ++ values earlier
    binding t = case t of
        T_Assignment _ Assign name [] value -> (,) name <$> getLiteralString value
        _ -> Nothing

-- Whether one of these options is turned on, or one of these shells emulated,
-- for the rest of the script
prop_containsZshOption1 = containsZshOption ["ksharrays"] ["sh", "ksh"] (root "setopt ksh_arrays")
    && not (containsZshOption ["ksharrays"] ["sh", "ksh"] (root "setopt shwordsplit globsubst"))
  where root = fromJust . prRoot . pScript . ("#!/bin/zsh\n" ++)
prop_containsZshOption2 = containsZshOption ["globsubst"] ["sh", "ksh", "csh"] (root "emulate csh")
    && not (containsZshOption ["globsubst"] ["sh", "ksh", "csh"] (root "setopt ksharrays; unsetopt globsubst"))
  where root = fromJust . prRoot . pScript . ("#!/bin/zsh\n" ++)
containsZshOption options emulations root = any turnsOn $ zshOptionChanges root
  where
    turnsOn c =
        case c of
            ZshSetOption o -> o `elem` options
            ZshEmulate e -> e `elem` emulations
            _ -> False

-- zsh's MULTIOS sends output to all the redirections of an fd, and a pipe.
-- It's on unless the script turns it off or emulates another shell.
prop_containsZshMultiosOff1 = all (containsZshMultiosOff . root) ["unsetopt multios", "setopt nomultios", "emulate sh"]
  where root = fromJust . prRoot . pScript . ("#!/bin/zsh\n" ++)
prop_containsZshMultiosOff2 = not $ any (containsZshMultiosOff . root) ["setopt ksharrays shwordsplit", "(unsetopt multios)"]
  where root = fromJust . prRoot . pScript . ("#!/bin/zsh\n" ++)
containsZshMultiosOff root = any turnsOff $ zshOptionChanges root
  where
    turnsOff c =
        case c of
            ZshUnsetOption "multios" -> True
            ZshEmulate e -> e `elem` ["sh", "ksh", "csh"]
            _ -> False

-- zsh with its own rules for unquoted expansions: they aren't split or
-- globbed, and $array is the whole array.
isNativeZsh params = shellType params == Zsh && not (hasZshShCompatibility params)

-- Make sure all shells in supportedShellDialects resolve with shellForExecutable
prop_supportedShellsResolve = isJust $ sequence $ map shellForExecutable supportedShellDialects

prop_determineShell0 = determineShellTest "#!/bin/sh" == Sh
prop_determineShell1 = determineShellTest "#!/usr/bin/env ksh" == Ksh
prop_determineShell2 = determineShellTest "" == Bash
prop_determineShell3 = determineShellTest "#!/bin/sh -e" == Sh
prop_determineShell4 = determineShellTest "#!/bin/ksh\n#shellcheck shell=sh\nfoo" == Sh
prop_determineShell5 = determineShellTest "#shellcheck shell=sh\nfoo" == Sh
prop_determineShell6 = determineShellTest "#! /bin/sh" == Sh
prop_determineShell7 = determineShellTest "#! /bin/ash" == Dash
prop_determineShell8 = determineShellTest' (Just Ksh) "#!/bin/sh" == Sh
prop_determineShell9 = determineShellTest "#!/bin/env -S dash -x" == Dash
prop_determineShell10 = determineShellTest "#!/bin/env --split-string= dash -x" == Dash
prop_determineShell11 = determineShellTest "#!/bin/busybox sh" == BusyboxSh -- busybox sh is a specific shell, not posix sh
prop_determineShell12 = determineShellTest "#!/bin/busybox ash" == BusyboxSh

prop_determineShell13 = determineShellTest "#!/bin/zsh" == Zsh
prop_determineShell14 = determineShellTest "#!/usr/bin/env zsh -f" == Zsh
prop_determineShell15 = determineShellTest "#!/bin/bash\n# shellcheck shell=zsh\nfoo" == Zsh
prop_determineShell16 = determineShellTest' (Just Zsh) "" == Zsh

determineShellTest = determineShellTest' Nothing
determineShellTest' fallbackShell = determineShell fallbackShell . fromJust . prRoot . pScript
determineShell fallbackShell t = fromMaybe Bash $
    getCandidate t `mplus` fallbackShell
  where
    getCandidate (T_Annotation _ annotations s) = fromScript annotations s
    getCandidate s = fromScript [] s
    fromScript annotations (T_Script _ (T_Literal _ s) _) =
        shellFromAnnotations annotations (executableFromShebang s)

-- Given a root node, make a map from Id to parent Token.
-- This is used to populate parentMap in Parameters
getParentTree :: Token -> Map.Map Id Token
getParentTree t =
    snd $ execState (doStackAnalysis pre post t) ([], Map.empty)
  where
    pre t = modify (first ((:) t))
    post t = do
        (x, map) <- get
        case x of
          _:rest -> case rest of []    -> put (rest, map)
                                 (x:_) -> put (rest, Map.insert (getId t) x map)

-- Given a root node, make a map from Id to Token
getTokenMap :: Token -> Map.Map Id Token
getTokenMap t =
    execState (doAnalysis f t) Map.empty
  where
    f t = modify (Map.insert (getId t) t)


-- Is this token in a quoting free context? (i.e. would variable expansion split)
-- True:  Assignments, [[ .. ]], here docs, already in double quotes
-- False: Regular words
isStrictlyQuoteFree = isQuoteFreeNode True

-- Like above, but also allow some cases where splitting may be desired.
-- True:  Like above + for loops
-- False: Like above
isQuoteFree = isQuoteFreeNode False


isQuoteFreeNode strict shell tree t =
    isQuoteFreeElement t ||
        (fromMaybe False $ msum $ map isQuoteFreeContext $ NE.tail $ getPath tree t)
  where
    -- Is this node self-quoting in itself?
    isQuoteFreeElement t =
        case t of
            T_Assignment id _ _ _ _ -> assignmentIsQuoting id
            T_FdRedirect {}         -> True
            _                       -> False

    -- Are any subnodes inherently self-quoting?
    isQuoteFreeContext t =
        case t of
            TC_Nullary _ DoubleBracket _    -> return True
            TC_Unary _ DoubleBracket _ _    -> return True
            TC_Binary _ DoubleBracket _ _ _ -> return True
            TA_Sequence {}                  -> return True
            T_Arithmetic {}                 -> return True
            T_Assignment id _ _ _ _         -> return $ assignmentIsQuoting id
            T_Redirecting {}                -> return False
            T_DoubleQuoted _ _              -> return True
            T_DollarDoubleQuoted _ _        -> return True
            T_CaseExpression {}             -> return True
            T_HereDoc {}                    -> return True
            T_DollarBraced {}               -> return True
            -- When non-strict, pragmatically assume it's desirable to split here
            T_ForIn {}                      -> return (not strict)
            T_SelectIn {}                   -> return (not strict)
            _                               -> Nothing

    -- Check whether this assignment is self-quoting due to being a recognized
    -- assignment passed to a Declaration Utility. This will soon be required
    -- by POSIX: https://austingroupbugs.net/view.php?id=351
    assignmentIsQuoting id = shellParsesParamsAsAssignments || not (isAssignmentParamToCommand id)
    shellParsesParamsAsAssignments = shell /= Sh

    -- Is this assignment a parameter to a command like export/typeset/etc?
    isAssignmentParamToCommand id =
        case Map.lookup id tree of
            Just (T_SimpleCommand _ _ (_:args)) -> id `elem` (map getId args)
            _ -> False

-- Check if a token is a parameter to a certain command by name:
-- Example: isParamTo (parentMap params) "sed" t
isParamTo :: Map.Map Id Token -> String -> Token -> Bool
isParamTo tree cmd =
    go
  where
    go x = case Map.lookup (getId x) tree of
                Nothing     -> False
                Just parent -> check parent
    check t =
        case t of
            T_SingleQuoted _ _ -> go t
            T_DoubleQuoted _ _ -> go t
            T_NormalWord _ _   -> go t
            T_SimpleCommand {} -> isCommand t cmd
            T_Redirecting {}   -> isCommand t cmd
            _                  -> False

-- Get the parent command (T_Redirecting) of a Token, if any.
getClosestCommand :: Map.Map Id Token -> Token -> Maybe Token
getClosestCommand tree t =
    findFirst findCommand $ NE.toList $ getPath tree t
  where
    findCommand t =
        case t of
            T_Redirecting {} -> return True
            T_Script {}      -> return False
            _                -> Nothing

-- Like above, if koala_man knew Haskell when starting this project.
getClosestCommandM t = do
    params <- ask
    return $ getClosestCommand (parentMap params) t

-- Is the token used as a command name (the first word in a T_SimpleCommand)?
usedAsCommandName tree token = go (getId token) (NE.tail $ getPath tree token)
  where
    go currentId (T_NormalWord id [word]:rest)
        | currentId == getId word = go id rest
    go currentId (T_DoubleQuoted id [word]:rest)
        | currentId == getId word = go id rest
    go currentId (t@(T_SimpleCommand _ _ (word:_)):_) =
        getId word == currentId || getId (getCommandTokenOrThis t) == currentId
    go _ _ = False

-- Version of the above taking the map from the current context
-- Todo: give this the name "getPath"
getPathM t = do
    params <- ask
    return $ getPath (parentMap params) t

isParentOf tree parent child =
    any (\t -> parentId == getId t) (getPath tree child)
  where
    parentId = getId parent

parents params = getPath (parentMap params)

-- Find the first match in a list where the predicate is Just True.
-- Stops if it's Just False and ignores Nothing.
findFirst :: (a -> Maybe Bool) -> [a] -> Maybe a
findFirst p = foldr go Nothing
  where
    go x acc =
      case p x of
        Just True  -> return x
        Just False -> Nothing
        Nothing    -> acc

-- Check whether a word is entirely output from a single command
tokenIsJustCommandOutput t = case t of
    T_NormalWord id [T_DollarExpansion _ cmds] -> check cmds
    T_NormalWord id [T_DoubleQuoted _ [T_DollarExpansion _ cmds]] -> check cmds
    T_NormalWord id [T_Backticked _ cmds] -> check cmds
    T_NormalWord id [T_DoubleQuoted _ [T_Backticked _ cmds]] -> check cmds
    _ -> False
  where
    check [x] = not $ isOnlyRedirection x
    check _   = False

-- TODO: Replace this with a proper Control Flow Graph
getVariableFlow params t =
    reverse $ execState (doStackAnalysis startScope endScope t) []
  where
    startScope t =
        let scopeType = leadType params t
        in do
            when (scopeType /= NoneScope) $ modify (StackScope scopeType:)
            when (assignFirst t) $ setWritten t

    endScope t =
        let scopeType = leadType params t
        in do
            setRead t
            unless (assignFirst t) $ setWritten t
            when (scopeType /= NoneScope) $ modify (StackScopeEnd:)

    assignFirst T_ForIn {}    = True
    assignFirst T_SelectIn {} = True
    assignFirst (T_BatsTest {}) = True
    assignFirst _             = False

    isZsh = shellType params == Zsh
    unshadowedPrintf = not (Set.member "printf" $ definedNames params)

    setRead t =
        let found   = getReferencedVariables (parentMap params) t
            read    = if isZsh then dropZshPatterns t found ++ getZshReferencedVariablesWithPrintf unshadowedPrintf t else found
        in mapM_ (\v -> modify (Reference v:)) read

    setWritten t =
        let written = if isZsh then getZshModifiedVariables t else getModifiedVariables t
        in mapM_ (\v -> modify (Assignment v:)) written


-- zsh: the -file in ${opts[(I)(-f|-file)]} is a pattern, not a variable, but the
-- last in ${opts[(I)-f,last]} is a number
dropZshPatterns t references =
    case t of
        T_DollarBraced _ _ l | isSearch $ dropWhile (/= '[') str ->
            [r | r@(_, place, name) <- references, getId place /= getId l || name `elem` kept]
          where
            str = concat $ oversimplify l
            kept = getIndexReferences afterComma ++ getOffsetReferences (getBracedModifier str)
            afterComma = if ',' `elem` str then '[' : reverse (takeWhile (/= ',') $ reverse str) else ""
        _ -> references
  where
    isSearch s =
        case s of
            '[':'(':rest -> let (flags, after) = span (`elem` "beiIkKrRnw") rest
                            in ")" `isPrefixOf` after && any (`elem` "iIkKrR") flags
            _ -> False

leadType params t =
    case t of
        T_DollarExpansion _ _  -> SubshellScope "$(..) expansion"
        T_Backticked _ _  -> SubshellScope "`..` expansion"
        T_Backgrounded _ _  -> SubshellScope "backgrounding &"
        T_KshCoprocess _ _  -> SubshellScope "backgrounding |&"
        T_Subshell _ _  -> SubshellScope "(..) group"
        T_BatsTest {} -> SubshellScope "@bats test"
        T_CoProcBody _ _  -> SubshellScope "coproc"
        T_Function {} -> FunctionScope
        T_AnonymousFunction {} -> FunctionScope
        T_Redirecting {}  ->
            if causesSubshell == Just True
            then SubshellScope "pipeline"
            else NoneScope
        _ -> NoneScope
  where
    parentPipeline = do
        parent <- Map.lookup (getId t) (parentMap params)
        case parent of
            T_Pipeline {} -> return parent
            _             -> Nothing

    causesSubshell = do
        (T_Pipeline _ _ list) <- parentPipeline
        return $ case list of
            _:_:_ -> not (hasLastpipe params) || getId (last list) /= getId t
            _ -> False

getModifiedVariables t =
    case t of
        T_SimpleCommand _ vars [] ->
            [(x, x, name, dataTypeFrom DataString w) | x@(T_Assignment id _ name _ w) <- vars]
        T_SimpleCommand {} ->
            getModifiedVariableCommand t

        TA_Unary _ op v@(TA_Variable _ name _) | "--" `isInfixOf` op || "++" `isInfixOf` op ->
            [(t, v, name, DataString SourceInteger)]
        TA_Assignment _ op (TA_Variable _ name _) rhs -> do
            guard $ op `elem` ["=", "*=", "/=", "%=", "+=", "-=", "<<=", ">>=", "&=", "^=", "|="]
            return (t, t, name, DataString SourceInteger)

        T_BatsTest {} -> [
            (t, t, "lines", DataArray SourceExternal),
            (t, t, "status", DataString SourceInteger),
            (t, t, "output", DataString SourceExternal),
            (t, t, "stderr", DataString SourceExternal),
            (t, t, "stderr_lines", DataArray SourceExternal)
            ]

        -- Count [[ -v foo ]] as an "assignment".
        -- This is to prevent [ -v foo ] being unassigned or unused.
        TC_Unary id _ "-v" token -> maybeToList $ do
            str <- getVariableForTestDashV token
            return (t, token, str, DataString SourceChecked)

        TC_Unary _ _ "-n" token -> markAsChecked t token
        TC_Unary _ _ "-z" token -> markAsChecked t token
        TC_Nullary _ _ token -> markAsChecked t token

        T_DollarBraced _ _ l -> maybeToList $ do
            let string = concat $ oversimplify l
            let modifier = getBracedModifier string
            guard $ any (`isPrefixOf` modifier) ["=", ":="]
            return (t, t, getBracedReference string, DataString $ SourceFrom [l])

        T_FdRedirect _ ('{':var) op -> -- {foo}>&2 modifies foo
            [(t, t, takeWhile (/= '}') var, DataString SourceInteger) | not $ isClosingFileOp op]

        T_CoProc _ Nothing _ ->
            [(t, t, "COPROC", DataArray SourceInteger)]

        T_CoProc _ (Just token) _ -> do
            name <- maybeToList $ getLiteralString token
            [(t, t, name, DataArray SourceInteger)]

        --Points to 'for' rather than variable
        T_ForIn id names [] _ -> [(t, t, str, DataString SourceExternal) | str <- names]
        T_ForIn id names words _ -> [(t, t, str, DataString $ SourceFrom words) | str <- names]
        T_SelectIn id str words _ -> [(t, t, str, DataString $ SourceFrom words)]
        _ -> []
  where
    markAsChecked place token = mapMaybe (f place) $ getWordParts token
    f place t = case t of
            T_DollarBraced _ _ l ->
                let str = getBracedReference $ concat $ oversimplify l in do
                    guard $ isVariableName str
                    return (place, t, str, DataString SourceChecked)
            _ -> Nothing


-- Variables set by bats' run command
getBatsRunVariables args =
    [
        ("status", DataString SourceInteger),
        ("output", DataString SourceExternal),
        ("lines", DataArray SourceExternal)
    ] ++ if "--separate-stderr" `elem` opts then [
        ("stderr", DataString SourceExternal),
        ("stderr_lines", DataArray SourceExternal)
    ] else []
  where
    opts = takeWhile (\s -> s == "!" || (s /= "--" && "-" `isPrefixOf` s)) $
        map (fromMaybe "" . getLiteralString) args

-- Consider 'export/declare -x' a reference, since it makes the var available
getReferencedVariableCommand base@(T_SimpleCommand _ _ (T_NormalWord _ (T_Literal _ x:_):rest)) =
    case x of
        "declare" -> forDeclare
        "typeset" -> forDeclare

        "export" -> if "f" `elem` flags
            then []
            else concatMap getReference rest
        "local" -> if "x" `elem` flags
            then concatMap getReference rest
            else []
        "trap" ->
            case rest of
                head:_ -> map (\x -> (base, head, x)) $ getVariablesFromLiteralToken head
                _ -> []
        "alias" -> [(base, token, name) | token <- rest, name <- getVariablesFromLiteralToken token]
        _ -> []
  where
    forDeclare =
            if
                any (`elem` flags) ["x", "p"] &&
                    (not $ any (`elem` flags) ["f", "F"])
            then concatMap getReference rest
            else []

    getReference t@(T_Assignment _ _ name _ value) = [(t, t, name)]
    getReference t@(T_NormalWord _ [T_Literal _ name]) | not ("-" `isPrefixOf` name) = [(t, t, name)]
    getReference _ = []
    flags = map snd $ getAllFlags base

getReferencedVariableCommand _ = []

-- The function returns a tuple consisting of four items describing an assignment.
-- Given e.g. declare foo=bar
-- (
--   BaseCommand :: Token,     -- The command/structure assigning the variable, i.e. declare foo=bar
--   AssignmentToken :: Token, -- The specific part that assigns this variable, i.e. foo=bar
--   VariableName :: String,   -- The variable name, i.e. foo
--   VariableValue :: DataType -- A description of the value being assigned, i.e. "Literal string with value foo"
-- )
getModifiedVariableCommand base@(T_SimpleCommand id cmdPrefix (T_NormalWord _ (T_Literal _ x:_):rest)) =
   filter (\(_,_,s,_) -> not ("-" `isPrefixOf` s)) $
    case x of
        "builtin" ->
            getModifiedVariableCommand $ T_SimpleCommand id cmdPrefix rest
        "read" ->
            let fallback = catMaybes $ takeWhile isJust (reverse $ map getLiteral rest)
            in fromMaybe fallback $ do
                parsed <- getGnuOpts flagsForRead rest
                case lookup "a" parsed of
                    Just (_, var) -> (:[]) <$> getLiteralArray var
                    Nothing -> return $ catMaybes $
                        map (getLiteral . snd . snd) $ filter (null . fst) parsed

        "getopts" ->
            case rest of
                opts:var:_ -> maybeToList $ getLiteral var
                _          -> []

        "let" -> concatMap letParamToLiteral rest

        "export" ->
            if "f" `elem` flags then [] else concatMap getModifierParamString rest

        "declare" -> forDeclare
        "typeset" -> forDeclare

        "local" -> concatMap getModifierParamString rest
        "readonly" ->
            if any (`elem` flags) ["f", "p"]
            then []
            else concatMap getModifierParamString rest
        "set" -> maybeToList $ do
            params <- getSetParams rest
            return (base, base, "@", DataString $ SourceFrom params)

        "printf" -> maybeToList $ getPrintfVariable rest
        "wait" ->   maybeToList $ getWaitVariable rest

        "mapfile" -> maybeToList $ getMapfileArray base rest
        "readarray" -> maybeToList $ getMapfileArray base rest
        "compgen" -> maybeToList $ getCompgenArray rest

        "DEFINE_boolean" -> maybeToList $ getFlagVariable rest
        "DEFINE_float" -> maybeToList $ getFlagVariable rest
        "DEFINE_integer" -> maybeToList $ getFlagVariable rest
        "DEFINE_string" -> maybeToList $ getFlagVariable rest

        "run" -> [(base, base, name, value) | (name, value) <- getBatsRunVariables rest]

        _ -> []
  where
    flags = map snd $ getAllFlags base
    stripEquals s = drop 1 $ dropWhile (/= '=') s
    stripEqualsFrom (T_NormalWord id1 (T_Literal id2 s:rs)) =
        T_NormalWord id1 (T_Literal id2 (stripEquals s):rs)
    stripEqualsFrom (T_NormalWord id1 [T_DoubleQuoted id2 [T_Literal id3 s]]) =
        T_NormalWord id1 [T_DoubleQuoted id2 [T_Literal id3 (stripEquals s)]]
    stripEqualsFrom t = t

    forDeclare = if any (`elem` flags) ["F", "f", "p"] then [] else declaredVars

    declaredVars = concatMap (getModifierParam defaultType) rest
      where
        defaultType = if any (`elem` flags) ["a", "A"] then DataArray else DataString

    getLiteralOfDataType t d = do
        s <- getLiteralString t
        when ("-" `isPrefixOf` s) $ fail "argument"
        return (base, t, s, d)

    getLiteral t = getLiteralOfDataType t (DataString SourceExternal)

    getLiteralArray t = getLiteralOfDataType t (DataArray SourceExternal)

    getModifierParamString = getModifierParam DataString

    getModifierParam def t@(T_Assignment _ _ name _ value) =
        [(base, t, name, dataTypeFrom def value)]
    getModifierParam def t@T_NormalWord {} = maybeToList $ do
        name <- getLiteralString t
        guard $ isVariableName name
        return (base, t, name, def SourceDeclaration)
    getModifierParam _ _ = []

    letParamToLiteral token =
          if null var
            then []
            else [(base, token, var, DataString $ SourceFrom [stripEqualsFrom token])]
        where var = takeWhile isVariableChar $ dropWhile (`elem` "+-") $ concat $ oversimplify token

    getSetParams (t:_:rest) | getLiteralString t == Just "-o" = getSetParams rest
    getSetParams (t:rest) =
        let s = getLiteralString t in
            case s of
                Just "--"    -> return rest
                Just ('-':_) -> getSetParams rest
                _            -> return (t:fromMaybe [] (getSetParams rest))
    getSetParams [] = Nothing

    getPrintfVariable list = getFlagAssignedVariable "v" (SourceFrom list) $ getBsdOpts "v:" list
    getWaitVariable   list = getFlagAssignedVariable "p" SourceInteger     $ return $ getGenericOpts list

    -- compgen -V arr stores the completions in the array arr rather than printing them
    getCompgenArray list = do
        let flags = getGenericOpts list
        (_, (_, value)) <- find ((== "V") . fst) flags
        name <- getLiteralString value
        guard $ isVariableName name
        return (base, value, name, DataArray SourceExternal)

    getFlagAssignedVariable str dataSource maybeFlags = do
        flags <- maybeFlags
        (_, (flag, value)) <- find ((== str) . fst) flags
        variableName <- getLiteralStringExt (const $ return "!") value
        let (baseName, index) = span (/= '[') variableName
        return (base, value, baseName, (if null index then DataString else DataArray) dataSource)

    -- mapfile has some curious syntax allowing flags plus 0..n variable names
    -- where only the first non-option one is used if any.
    getMapfileArray base rest = parseArgs `mplus` fallback
      where
        parseArgs :: Maybe (Token, Token, String, DataType)
        parseArgs = do
            args <- getGnuOpts "d:n:O:s:u:C:c:t" rest
            case [y | ("",(_,y)) <- args] of
                [] ->
                    return (base, base, "MAPFILE", DataArray SourceExternal)
                first:_ -> do
                    name <- getLiteralString first
                    guard $ isVariableName name
                    return (base, first, name, DataArray SourceExternal)
        -- If arg parsing fails (due to bad or new flags), get the last variable name
        fallback :: Maybe (Token, Token, String, DataType)
        fallback = do
            (name, token) <- listToMaybe . mapMaybe f $ reverse rest
            return (base, token, name, DataArray SourceExternal)
        f arg = do
            name <- getLiteralString arg
            guard $ isVariableName name
            return (name, arg)

    -- get the FLAGS_ variable created by a shflags DEFINE_ call
    getFlagVariable (n:v:_) = do
        name <- getLiteralString n
        return (base, n, "FLAGS_" ++ name, DataString $ SourceExternal)
    getFlagVariable _ = Nothing

getModifiedVariableCommand _ = []

-- Given a NormalWord like foo or foo[$bar], get foo.
-- Primarily used to get references for [[ -v foo[bar] ]]
getVariableForTestDashV :: Token -> Maybe String
getVariableForTestDashV t = do
    str <- takeWhile ('[' /=) <$> getLiteralStringExt toStr t
    guard $ isVariableName str
    return str
  where
    -- foo[bar] gets parsed with [bar] as a glob, so undo that
    toStr (T_Glob _ s) = return s
    -- Turn foo[$x] into foo[\0] so that we can get the constant array name
    -- in a non-constant expression (while filtering out foo$x[$y])
    toStr _ = return "\0"

-- References that only exist in zsh: the name in ${(f)name}, ${=name} and
-- similar, and $vars in prompt strings like PROMPT='$(git_prompt_info) $x',
-- which zsh expands each time it shows the prompt.
prop_getZshReferencedVariables1 = zshReferencedNames "#!/bin/zsh\necho ${(f)lines} ${=words} ${(j:,:)list}" == ["lines", "words", "list"]
prop_getZshReferencedVariables3 = zshReferencedNames "#!/bin/zsh\necho ${(j(|))list} ${(s.).)x}" == ["list", "x"]
prop_getZshReferencedVariables2 = zshReferencedNames "#!/bin/zsh\nRPROMPT='$branch %~'" == ["branch"]
zshReferencedNames s = [name | (_, _, name) <- concatMap getZshReferencedVariables (allTokens s)]
  where
    allTokens s = execWriter $ doAnalysis (tell . (:[])) $ fromJust . prRoot . pScript $ s

getZshReferencedVariables = getZshReferencedVariablesWithPrintf True

getZshReferencedVariablesWithPrintf unshadowedPrintf t =
    case t of
        T_DollarBraced _ _ l -> maybeToList $ do
            let str = concat $ oversimplify l
            name <- getZshBracedReference str
            guard $ name /= getBracedReference str
            return (t, t, name)
        T_Assignment _ _ name _ word
            | name `elem` zshPromptVariables && name `notElem` ["PS1", "PS2", "PS3", "PS4"] ->
                map (\x -> (t, t, x)) $ getVariablesFromLiteralToken word
        T_SimpleCommand {} ->
            map (\x -> (t, t, x)) (zshCompletionArrayNames t ++ zshStatusNames t ++ zshPrintfNames unshadowedPrintf t)
                ++ [(t, quoted, x) | (quoted, x) <- zshSpecStringNames t]
        _ -> []

-- zsh's completion functions take the names of arrays, as in `_describe
-- 'command' cmds`, `compadd -a values` or `_wanted tag expl x compadd -k map`
prop_zshCompletionArrayNames1 = zshReferencedNames "#!/bin/zsh\n_describe -t commands 'command' cmds descs -V x -- more" == ["cmds", "descs", "more"]
prop_zshCompletionArrayNames2 = zshReferencedNames "#!/bin/zsh\n_wanted tag expl 'value' compadd \"$expl[@]\" -Q -d disp -a values extra" == ["expl", "disp", "values", "extra"]
prop_zshCompletionArrayNames3 = zshReferencedNames "#!/bin/zsh\ncompadd -k assoc; compadd -- words; compadd -X 'x' -- -a; _values -s , -O subopts 'x' a b" == ["assoc", "subopts"]
prop_zshCompletionArrayNames4 = zshReferencedNames "#!/bin/zsh\ncompadd -Qa - list; compadd -ddisp -- w; _describe -ttag 'd' one -- two three" == ["list", "disp", "one", "two", "three"]
prop_zshCompletionArrayNames5 = zshReferencedNames "#!/bin/zsh\n_wanted -C x -V tag expl 'd' compadd a\n_requested tag; _description -J tag out 'd'" == ["expl", "out"]
prop_zshCompletionArrayNames6 = zshReferencedNames "#!/bin/zsh\nnoglob _arguments '($outputs)-j[x]' '*:a:compadd -k assoc' \"$plain\"" == ["outputs", "assoc"]
prop_zshCompletionArrayNames7 = zshReferencedNames "#!/bin/zsh\necho '$literal compadd -a nope'" == []
prop_zshCompletionArrayNames8 = zshReferencedNames "#!/bin/zsh\n_alternative -C ctx -O seq 'a:b:c'; _arguments -s -O opts '1:x'" == ["seq", "opts"]
prop_zshCompletionArrayNames9 = zshReferencedNames "#!/bin/zsh\n_arguments '-Block_Size:number:' '-Old_Type' -O nope" == []
zshCompletionArrayNames t =
    case t of
        T_SimpleCommand _ _ ws ->
            let command = dropWhile (`elem` zshPrecommandModifiers) (map literal ws)
                fromHelper =
                    case command of
                        c : args | c `elem` zshLabelHelpers -> take 1 . drop 1 $ skipZshLabelOptions id args
                        _ -> []
            in filter isName $ fromHelper ++
                case dropWhile (`notElem` ["compadd", "_describe", "_values", "_alternative", "_arguments"]) (map literal ws) of
                    "compadd" : args -> compadd False args
                    "_describe" : args -> describe args
                    "_values" : args -> values args
                    "_alternative" : args -> optionO "" ["-C"] args
                    "_arguments" : args -> optionO "nswWCRS" ["-A", "-M"] args
                    _ -> []
        _ -> []
  where
    -- A word that isn't a literal, like "$expl[@]", is skipped
    literal = fromMaybe "" . getLiteralString
    isName = isZshName
    compadd = zshCompaddNames

    -- _describe [-oO12JVx] [-t tag] descr name1 [name2] [opt...] [-- name1 [name2] [opt...]]...
    describe args =
        case args of
            "-t" : _ : rest -> describe rest
            ('-':'t':_:_) : rest -> describe rest
            ('-':flags@(_:_)) : rest | all (`elem` "oO12JVx") flags -> describe rest
            _ : rest -> describeNames rest
            [] -> []
    describeNames args =
        case args of
            name1 : rest | isName name1 ->
                let (name2, rest') =
                        case rest of
                            n : more | isName n -> ([n], more)
                            _ -> ([], rest)
                in name1 : name2 ++ describeNames (drop 1 $ dropWhile (/= "--") rest')
            _ -> []

    -- _values -O name: an array of options to pass on to compadd
    values args =
        case args of
            "-O" : name : _ -> [name]
            ('-':'O':name@(_:_)) : _ -> [name]
            flag : _ : rest | flag `elem` ["-s", "-S"] -> values rest
            ('-':_) : rest -> values rest
            _ -> []

    -- _alternative -O name and _arguments -O name: an array of arguments
    -- passed on to the actions. Only the leading options are read, since a
    -- spec can start with a dash too, as in '-Old_Type'.
    optionO flags withValue args =
        case args of
            "-O" : name : _ -> [name]
            flag : _ : rest | flag `elem` withValue -> optionO flags withValue rest
            ('-':letters@(_:_)) : rest | all (`elem` flags) letters -> optionO flags withValue rest
            _ -> []

zshPrecommandModifiers = ["noglob", "builtin", "nocorrect", "-"]

isZshName n = not (null n) && all isVariableChar n && not (isDigit $ head n)

-- compadd: with -a the words are names of arrays, with -k names of
-- associative arrays, and -d and -F take the name of an array
zshCompaddNames :: Bool -> [String] -> [String]
zshCompaddNames names args =
    case args of
        "--" : rest -> if names then rest else []
        "" : rest -> zshCompaddNames names rest
        ('-':cluster@(_:_)) : rest -> option names cluster rest
        _ -> if names then args else []
  where
    option names cluster rest =
        case cluster of
            [] -> zshCompaddNames names rest
            c:more
                | c `elem` "ak" -> option True more rest
                | c `elem` "FPSpsiIWdJXxVrRDOAEM" ->
                    -- the argument is the rest of the word, or the next word
                    let (argument, rest') = if null more then (take 1 rest, drop 1 rest) else ([more], rest)
                    in (if c `elem` "dF" then argument else []) ++ zshCompaddNames names rest'
                | c == 'o' -> zshCompaddNames names $
                    if null more then skipOrdering rest else rest
                | otherwise -> option names more rest

    -- The optional sort order consumes a word before the candidate arguments.
    skipOrdering (order : rest)
        | order `elem` ["match", "nosort", "numeric", "reverse"] = rest
    skipOrdering args = args

-- The specs given to _arguments and friends are often quoted and evaluated
-- later, as in '($outputs)-j' or '*:x:compadd -a values'. The names in them
-- are read, but may be set by the completion system itself, so they're
-- reported with the quoted token and never as unassigned.
zshSpecStringNames t =
    case t of
        T_SimpleCommand _ _ ws
            | any (`elem` specCommands) (take 1 $ command ws) ->
                [(quoted, name) | (quoted, s) <- concatMap singleQuotedParts ws, name <- specNames s, isZshName name]
        _ -> []
  where
    specCommands = ["_arguments", "_alternative", "_regex_words", "_regex_arguments", "_values"]
    command = dropWhile (`elem` zshPrecommandModifiers) . map (fromMaybe "" . getLiteralString)
    singleQuotedParts word =
        case word of
            T_NormalWord _ parts -> concatMap singleQuotedParts parts
            T_SingleQuoted _ s -> [(word, s)]
            _ -> []
    specNames s =
        getVariablesFromLiteral s ++ zshCompaddNames False (drop 1 $ dropWhile (/= "compadd") (specWords s))
    specWords = words . map (\c -> if c == ':' then ' ' else c)

-- zsh completion helpers whose second argument names the array they set, as in
-- `_wanted tag expl description compadd "$expl[@]"`
zshLabelHelpers = ["_wanted", "_requested", "_all_labels", "_next_label", "_description"]

skipZshLabelOptions :: (a -> String) -> [a] -> [a]
skipZshLabelOptions text args =
    case args of
        x : _ : rest | text x == "-C" -> skipZshLabelOptions text rest
        x : rest | isOption (text x) -> skipZshLabelOptions text rest
        _ -> args
  where
    isOption s =
        case s of
            "-" -> True
            '-' : flags@(_:_) -> all (`elem` "x12VJ") flags
            _ -> False

-- zsh evaluates the argument of return and exit as arithmetic, so the names in
-- `return ret` or `exit ret+1` are read
prop_zshStatusNames1 = zshReferencedNames "#!/bin/zsh\nreturn ret+1; exit code; return 3; return $x" == ["ret", "code"]
zshStatusNames t =
    case t of
        T_SimpleCommand _ _ [cmd, arg]
            | getLiteralString cmd `elem` [Just "return", Just "exit"] ->
                maybe [] zshArithmeticNames (getLiteralString arg)
        _ -> []

-- zsh's printf evaluates the argument of a numeric conversion like %d as
-- arithmetic, so `printf '%d;%x\n' r g` reads r and g. With more arguments
-- than conversions, the format is used again.
prop_zshPrintfNames1 = zshReferencedNames "#!/bin/zsh\nprintf '\\e[48;2;%d;%d;%dm ' r g b; printf '%s=%5.*f\\n' name prec val"
    == ["r", "g", "b", "prec", "val"]
prop_zshPrintfNames2 = null $ zshReferencedNames "#!/bin/zsh\nprintf '%s %c %%d\\n' a b; printf '%2$d %1$d' x y; printf $fmt n; printf -v out '%s' s"
prop_zshPrintfNames3 = zshReferencedNames "#!/bin/zsh\nprintf -v out '%d' n+1; printf -- '%i/%s\\n' i s j t"
    == ["n", "i", "j"]
prop_zshPrintfNamesUncertainArity = zshReferencedNames "#!/bin/zsh\nprintf '%d %s %d' first \"$@\" last\nprintf '%s %d' $(generate) other"
    == ["first"]
prop_zshPrintfNamesFixedArity = zshReferencedNames "#!/bin/zsh\nbuiltin printf '%s|%b|%*.*f' \"$label\" text width prec val"
    == ["width", "prec", "val"]
prop_zshPrintfNamesEarlyStop = zshReferencedNames "#!/bin/zsh\nprintf '%d%b%d' first '\\c' last"
    == ["first"]
zshPrintfNames unshadowed t = fromMaybe [] $ do
    argv <- getCommandArgv t
    args <- case argv of
        builtin:cmd:rest | getLiteralString builtin == Just "builtin" && getLiteralString cmd == Just "printf" -> Just rest
        cmd:rest | unshadowed && getLiteralString cmd == Just "printf" -> Just rest
        _ -> Nothing
    format:values <- return $ dropOptions args
    kinds <- conversions =<< getLiteralString format
    guard $ any numeric kinds
    return $ collect $ zip (cycle kinds) values
  where
    numeric c = c `elem` "diouxXeEfFgGaA"
    -- Once an argument can vanish or expand to multiple words the later
    -- source positions no longer identify format slots.
    collect ((kind, value):rest)
        | not (fixedWord value) = []
        | kind == 'b' && maybe True stops (getLiteralString value) = []
        | numeric kind = maybe [] zshArithmeticNames (getLiteralString value) ++ collect rest
        | otherwise = collect rest
    collect [] = []
    fixedWord value = isJust (getLiteralString value) || case value of
        T_NormalWord _ [T_DoubleQuoted {}] -> not (mayBecomeMultipleArgsIn True value)
        _ -> False

    stops ('\\':'c':_) = True
    stops ('\\':_:rest) = stops rest
    stops (_:rest) = stops rest
    stops [] = False
    dropOptions args =
        case map getLiteralString args of
            Just "-v" : _ : _ -> skipEndOfOptions (drop 2 args)
            _ -> skipEndOfOptions args
    skipEndOfOptions (arg:rest) | getLiteralString arg == Just "--" = rest
    skipEndOfOptions args = args

    -- '*' consumes an arithmetic argument; %b can stop all output.
    -- Numbered arguments need a different mapping.
    conversions format =
        case format of
            '%':'%':rest -> conversions rest
            '%':rest -> do
                let (spec, after) = span (`elem` "-+ #0123456789.*'") rest
                letter:remaining <- return after
                guard $ numeric letter || letter `elem` "bcsqn"
                more <- conversions remaining
                return $ map (const 'd') (filter (== '*') spec) ++ [letter] ++ more
            _:rest -> conversions rest
            [] -> return []

zshArithmeticNames :: String -> [String]
zshArithmeticNames s
    | all allowed s = filter startsName . words $ map (\c -> if isVariableChar c then c else ' ') s
    | otherwise = []
  where
    allowed c = isVariableChar c || c `elem` "+-*/%!()"
    startsName = not . all isDigit . take 1

-- Is this token part of a command run with zsh's noglob?
isZshNoglobbed :: Parameters -> Token -> Bool
isZshNoglobbed params t =
    shellType params == Zsh && any noglobbed (NE.toList $ getPath (parentMap params) t)
  where
    noglobbed (T_SimpleCommand _ _ ws) =
        "noglob" `elem` takeWhile (`elem` zshPrecommandModifiers) (map (fromMaybe "" . getLiteralString) ws)
    noglobbed _ = False

-- The name in a zsh parameter expansion with flags or prefixes, like the x in
-- ${(f)x}, ${(j:,:)x}, ${=x}, ${~x}, ${^x} and ${+x}
getZshBracedReference s =
    let name = takeWhile isVariableChar . dropWhile (`elem` "=~^+#") $ dropFlags s
    in if null name then Nothing else Just name
  where
    dropFlags ('(':rest) = snd $ zshFlags rest
    dropFlags x = x

-- zsh: the key in name[key] is arithmetic for a normal array or a string, and a
-- string for an associative array. This is whether name is known not to be an
-- associative array. Otherwise another file may declare it as one.
isZshIndexedName :: Parameters -> String -> Bool
isZshIndexedName params name =
    name `Set.member` wholeAssignments params
        || name `elem` zshInternalVariables && name `notElem` zshAssociativeArrays

-- Variables modified by zsh-specific commands, or by bash commands that take
-- different flags in zsh. Everything else is as in getModifiedVariables.
prop_getZshModifiedVariables1 = zshModifiedNames "read -A arr" == ["arr"]
prop_getZshModifiedVariables2 = zshModifiedNames "read -q 'yn?Continue? '" == ["yn"]
prop_getZshModifiedVariables3 = zshModifiedNames "read -t v w" == ["v", "w"]
prop_getZshModifiedVariables4 = zshModifiedNames "read -k 2 -u 0 key" == ["key"]
prop_getZshModifiedVariables5 = zshModifiedNames "read -e v" == []
prop_getZshModifiedVariables6 = zshModifiedNames "typeset -F x=1.5" == ["x"]
prop_getZshModifiedVariables7 = zshModifiedNames "integer n=3 m" == ["n", "m"]
prop_getZshModifiedVariables8 = zshModifiedNames "set -A arr a b" == ["arr"]
prop_getZshModifiedVariables9 = zshModifiedNames "zparseopts -D -E -A opts h=help v+:=verbose" == ["opts", "help", "verbose"]
prop_getZshModifiedVariables24 = zshModifiedNames "zparseopts -D -M -- h=o_help -help=h" == ["o_help"]
prop_getZshModifiedVariables25 = zshModifiedNames "zparseopts -D -- h=o_help -help=h" == ["o_help", "h"]
prop_getZshModifiedVariables26 = zshModifiedNames "zparseopts $flags -- h=o_help -help=h" == ["o_help"]
prop_getZshModifiedVariables10 = zshModifiedNames "zstyle -s ':ctx' style value" == ["value"]
prop_getZshModifiedVariables11 = zshModifiedNames "zstyle -a ':prezto:load' zmodule 'zmodules'" == ["zmodules"]
prop_getZshModifiedVariables12 = zshModifiedNames "vared -p 'Name: ' name" == ["name"]
prop_getZshModifiedVariables13 = zshModifiedNames "print -v out -f '%s' x" == ["out"]
prop_getZshModifiedVariables14 = zshModifiedNames "zformat -f result '%a' a:1" == ["result"]
prop_getZshModifiedVariables15 = zshModifiedNames ": ${c::=3}" == ["c"]
prop_getZshModifiedVariables16 = zshModifiedNames "builtin read -A arr" == ["arr"]
prop_getZshModifiedVariables17 = zshModifiedNames "zsystem flock -f lockfd file" == ["lockfd"]
prop_getZshModifiedVariables18 = zshModifiedNames "_wanted -V tag expl 'd' compadd a" == ["expl"]
prop_getZshModifiedVariables19 = zshModifiedNames "_requested tag" == []
prop_getZshModifiedVariables20 = zshModifiedNames "read -q \"yn?Disable $key now? \"" == ["yn"]
prop_getZshModifiedVariables21 = zshModifiedNames "read \"$name?Prompt\" \"a$b\"" == ["REPLY"]
prop_getZshModifiedVariables22 = zshModifiedNames "_pick_variant -r variant gnu='Free Soft' unix --version" == ["variant"]
prop_getZshModifiedVariables23 = zshModifiedNames "_call_function ret _foo; sysread -i $fd -c n buf; zstat -A st file; zselect -a ready -r 0" == ["ret", "n", "buf", "st", "ready"]
zshModifiedNames s = [name | (_, _, name, _) <- concatMap getZshModifiedVariables (allTokens s)]
  where
    allTokens s = execWriter $ doAnalysis (tell . (:[])) $ fromJust . prRoot . pScript $ "#!/bin/zsh\n" ++ s

getZshModifiedVariables t =
    case t of
        T_SimpleCommand id prefix (cmd:args) -> fromMaybe (getModifiedVariables t) $ do
            name <- getLiteralString cmd
            zshCommandAssignments t id prefix name args
        T_DollarBraced _ _ l ->
            let str = concat $ oversimplify l
                name = getBracedReference str
            in if "::=" `isPrefixOf` getBracedModifier str && isVariableName name
               then [(t, t, name, DataString $ SourceFrom [l])]
               else getModifiedVariables t
        _ -> getModifiedVariables t

-- The zsh read options precede the destination words. In particular, an
-- operand of -d or -u can look like another option.
zshReadOptions :: [Token] -> ([Char], [Token])
zshReadOptions = readOptions []
  where
    literal = getLiteralString
    readOptions acc list =
        case list of
            (t:rest) | Just s <- literal t, s `elem` ["-", "--"] -> (acc, rest)
            (t:rest) | Just ('-':opts@(_:_)) <- literal t -> readCluster acc opts rest
            _ -> (acc, list)
    readCluster acc opts rest =
        case opts of
            [] -> readOptions acc rest
            -- -u takes a number, or p for the coprocess, and zsh refuses
            -- anything else in the same word, like the 0ek of an old -u0ek.
            -- That was written as more options, so it's read as them.
            ('u':more) | not (null more || more == "p" || all isDigit more) ->
                readCluster ('u':acc) (dropWhile isDigit more) rest
            (c:more) | c `elem` "du" ->
                if null more then readOptions (c:acc) (drop 1 rest) else readOptions (c:acc) rest
            -- -t and -k take a number: the rest of their word when that starts
            -- with a digit, else the next word when that does, and then zsh
            -- drops the letters behind them (read -tr 5 has no -r). A word
            -- that isn't written out after them is taken for the number.
            (c:more) | c `elem` "tk" ->
                case more of
                    d:_ | isDigit d -> readOptions (c:acc) rest
                    _ | startsWithDigit rest || unknown rest -> readOptions (c:acc) (drop 1 rest)
                    _ -> readCluster (c:acc) more rest
            (c:more) -> readCluster (c:acc) more rest
    startsWithDigit (t:_) = maybe False (\s -> take 1 s /= "" && isDigit (head s)) (literal t)
    startsWithDigit [] = False
    unknown (t:_) = isNothing (literal t)
    unknown [] = False

zshCommandAssignments base id prefix name args =
    case name of
        _ | name `elem` ["builtin", "noglob", "nocorrect", "-"] ->
            return $ getZshModifiedVariables $ T_SimpleCommand id prefix args
        "read" -> return readNames
        "getln" -> return readNames
        "vared" -> return . maybeToList $ named DataString =<< lastMaybe args
        "integer" -> return declared
        "float" -> return declared
        "private" -> return declared
        _ | name `elem` ["typeset", "declare", "local"] ->
            -- In zsh, -F and -E declare floats, while -f, -p and -m don't assign
            return $ if any (`elem` flags) ["f", "p", "m"] then [] else declared
        "set" -> do
            (_, rest) <- find (\(flag, _) -> any (`isSuffixOf` flag) ["-A", "+A"] || isClusterWithA flag) $ withRest args
            arrayName <- listToMaybe rest
            return . maybeToList $ named DataArray arrayName
        "print" -> return . maybeToList $ named DataString =<< afterFlag 'v' args
        "zformat" -> return . maybeToList $ named DataString =<< (afterFlag 'f' args `mplus` afterFlag 'F' args `mplus` afterFlag 'a' args)
        "strftime" -> return . maybeToList $ named DataString =<< afterFlag 's' args
        "sysopen" -> return . maybeToList $ named DataString =<< afterFlag 'u' args
        "sysread" -> return $ maybeToList (named DataString =<< afterFlag 'c' args) ++ sysreadName
        "syswrite" -> return . maybeToList $ named DataString =<< afterFlag 'c' args
        "zstat" -> return . maybeToList $ named DataArray =<< (afterFlag 'A' args `mplus` afterFlag 'H' args)
        "zselect" -> return . maybeToList $ named DataArray =<< (afterFlag 'a' args `mplus` afterFlag 'A' args)
        -- compsys functions that take the name of a variable to set
        "_pick_variant" -> return . maybeToList $ named DataString =<< afterFlag 'r' args
        "_call_function" -> return . maybeToList $ named DataString =<< listToMaybe args
        "zsystem" -> return . maybeToList $ named DataString =<< afterFlag 'f' args
        "zparseopts" -> return zparseoptsNames
        "zstyle" -> return zstyleNames
        _ | name `elem` zshLabelHelpers ->
            return . maybeToList $ named DataArray
                =<< listToMaybe (drop 1 $ skipZshLabelOptions (fromMaybe "" . getLiteralString) args)
        _ -> Nothing
  where
    flags = map snd $ getAllFlags base
    literal t = getLiteralString t
    isClusterWithA s = "-" `isPrefixOf` s && 'A' `elem` s && all isAlpha (drop 1 s)
    withRest list = [(s, rest) | (t:rest) <- tails list, Just s <- [literal t]]
    lastMaybe [] = Nothing
    lastMaybe xs = Just (last xs)
    named dataType t = do
        s <- literal t
        guard $ isVariableName s
        return (base, t, s, dataType SourceExternal)

    -- The word after a flag like -v, also when it's the last of a cluster like -rv
    afterFlag c list = listToMaybe $ do
        (t:next:_) <- tails list
        Just s <- [literal t]
        guard $ "-" `isPrefixOf` s && not ("--" `isPrefixOf` s) && lastMaybe s == Just c
        return next

    declared = concatMap declaredVar args
    defaultType = if any (`elem` flags) ["a", "A"] then DataArray else DataString
    declaredVar t =
        case t of
            T_Assignment _ _ name _ value -> [(base, t, name, dataTypeFrom defaultType value)]
            T_NormalWord {} -> maybeToList $ do
                name <- literal t
                guard $ isVariableName name
                return (base, t, name, defaultType SourceDeclaration)
            _ -> []

    -- zsh's read: options first (d and u take an argument, t and k an
    -- optional number), then names. The first name can be name?prompt.
    -- With no names, REPLY (or reply with -A) is set. -e assigns nothing.
    readNames =
        let (options, rest) = zshReadOptions args
            names = [(t, takeWhile (/= '?') s) | t <- rest, Just s <- [literal t `mplus` withPrompt t]]
            valid = [(t, s) | (t, s) <- names, isVariableName s]
        in if 'e' `elem` options || 'E' `elem` options && null valid then [] else
            case valid of
                [] -> [(base, base, if 'A' `elem` options then "reply" else "REPLY", DataString SourceExternal)]
                ((t, s):more) | 'A' `elem` options -> [(base, t, s, DataArray SourceExternal)]
                _ -> [(base, t, s, DataString SourceExternal) | (t, s) <- valid]
    -- The prompt in "name?prompt" can have expansions, but not the name
    withPrompt t = do
        s <- getLiteralStringExt (const $ return "\0") t
        guard $ '?' `elem` takeWhile (/= '\0') s
        return s
    -- sysread [-c count] [-i in] [-o out] [-s size] [-t timeout] [name]
    sysreadName = case dropSysreadOptions args of
        [] -> [(base, base, "REPLY", DataString SourceExternal)]
        t:_ -> maybeToList $ named DataString t
    dropSysreadOptions list = case list of
        (t:_:rest) | Just ['-', _] <- literal t -> dropSysreadOptions rest
        (t:rest) | Just ('-':_) <- literal t -> dropSysreadOptions rest
        _ -> list
    -- zparseopts: -a NAME, -A NAME, and NAME in every spec=NAME
    zparseoptsNames = go args
      where
        go list =
            case list of
                (t:next:rest) | Just s <- literal t, s `elem` ["-a", "-A"] ->
                    maybeToList (named (if s == "-A" then DataArray else DataArray) next) ++ go rest
                (t:rest) | Just s <- literal t, "-" `isPrefixOf` s, '=' `notElem` s -> go rest
                (t:rest) | Just s <- literal t, '=' `elem` s ->
                    let arrayName = reverse . takeWhile (/= '=') $ reverse s
                    in [(base, t, arrayName, DataArray SourceExternal) | isVariableName arrayName, not $ isMapped arrayName] ++ go rest
                (_:rest) -> go rest
                [] -> []

        -- With -M, the h in `h=o_help -help=h` is the other option
        isMapped name = mayMap && name `elem` map (takeWhile (`notElem` "+:=")) (mapMaybe literal args)
        mayMap = any maps $ takeWhile ((`notElem` [Just "-", Just "--"]) . literal) args
        maps t = maybe True (\s -> "-" `isPrefixOf` s && all isAlpha (drop 1 s) && 'M' `elem` s) $ literal t

    -- zstyle -s/-b ctx style NAME, -a ctx style NAME, -g NAME
    zstyleNames =
        case args of
            (flag:_:_:target:_) | literal flag `elem` map Just ["-s", "-b", "-a"] ->
                maybeToList $ named (if literal flag == Just "-a" then DataArray else DataString) target
            (flag:target:_) | literal flag == Just "-g" -> maybeToList $ named DataArray target
            _ -> []

getReferencedVariables parents t =
    case t of
        T_DollarBraced id _ l -> let str = concat $ oversimplify l in
            (t, t, getBracedReference str) :
                map (\x -> (l, l, x)) (
                    getIndexReferences str
                    ++ getOffsetReferences (getBracedModifier str))
        TA_Variable id name _ ->
            if isArithmeticAssignment t
            then []
            else [(t, t, name)]
        T_Assignment id mode str _ word ->
            [(t, t, str) | mode == Append] ++ specialReferences str t word

        TC_Unary id _ "-v" token -> getIfReference t token
        TC_Unary id _ "-R" token -> getIfReference t token
        TC_Binary id DoubleBracket op lhs rhs ->
            if isDereferencingBinaryOp op
            then concatMap (getIfReference t) [lhs, rhs]
            else []

        T_FdRedirect _ ('{':var) op -> -- {foo}>&- references and closes foo
            [(t, t, takeWhile (/= '}') var) | isClosingFileOp op]
        x -> getReferencedVariableCommand x
  where
    -- Try to reduce false positives for unused vars only referenced from evaluated vars
    specialReferences name base word =
        if name `elem` [
            "PS1", "PS2", "PS3", "PS4",
            "PROMPT_COMMAND"
          ]
        then
            map (\x -> (base, base, x)) $
                getVariablesFromLiteralToken word
        else []

    literalizer t = case t of
        T_Glob _ s -> return s    -- Also when parsed as globs
        _          -> []

    getIfReference context token = maybeToList $ do
            str <- getVariableForTestDashV token
            return (context, token, getBracedReference str)

    isArithmeticAssignment t = case getPath parents t of
        this NE.:| TA_Assignment _ "=" lhs _ :_ -> lhs == t
        _                                  -> False

isDereferencingBinaryOp = (`elem` ["-eq", "-ne", "-lt", "-le", "-gt", "-ge"])

dataTypeFrom defaultType v = (case v of T_Array {} -> DataArray; _ -> defaultType) $ SourceFrom [v]


--- Command specific checks

-- Compare a command to a string: t `isCommand` "sed" (also matches /usr/bin/sed)
isCommand token str = isCommandMatch token (\cmd -> cmd  == str || ('/' : str) `isSuffixOf` cmd)

-- Compare a command to a literal. Like above, but checks full path.
isUnqualifiedCommand token str = isCommandMatch token (== str)

isCommandMatch token matcher = maybe False
    matcher (getCommandName token)

-- Does this regex look like it was intended as a glob?
-- True:  *foo*
-- False: .*foo.*
isConfusedGlobRegex :: String -> Bool
isConfusedGlobRegex ('*':_) = True
isConfusedGlobRegex [x,'*'] | x `notElem` "\\." = True
isConfusedGlobRegex _       = False

getVariablesFromLiteralToken token =
    getVariablesFromLiteral (getLiteralStringDef " " token)

-- Try to get referenced variables from a literal string like "$foo"
-- Ignores tons of cases like arithmetic evaluation and array indices.
prop_getVariablesFromLiteral1 =
    getVariablesFromLiteral "$foo${bar//a/b}$BAZ" == ["foo", "bar", "BAZ"]
getVariablesFromLiteral string =
    map head $ matchAllSubgroups variableRegex string
  where
    variableRegex = mkRegex "\\$\\{?([A-Za-z0-9_]+)"


-- Run a command if the shell is in the given list
whenShell l c = do
    params <- ask
    when (shellType params `elem` l ) c


filterByAnnotation asSpec params =
    filter (not . shouldIgnore)
  where
    token = asScript asSpec
    shouldIgnore note =
        any (shouldIgnoreFor (getCode note)) $
            getPath parents (T_Bang $ tcId note)
    shouldIgnoreFor _ T_Include {} = not $ asCheckSourced asSpec
    shouldIgnoreFor code t = isAnnotationIgnoringCode code t
    parents = parentMap params
    getCode = cCode . tcComment

shouldIgnoreCode params code t =
    any (isAnnotationIgnoringCode code) $
        getPath (parentMap params) t

-- Is this a ${#anything}, to get string length or array count?
isCountingReference (T_DollarBraced id _ token) =
    case concat $ oversimplify token of
        '#':_ -> True
        _     -> False
isCountingReference _ = False

-- FIXME: doesn't handle ${a:+$var} vs ${a:+"$var"}
isQuotedAlternativeReference t =
    case t of
        T_DollarBraced _ _ l ->
            getBracedModifier (concat $ oversimplify l) `matches` re
        _ -> False
  where
    re = mkRegex "(^|\\]):?\\+"

supportsArrays Bash = True
supportsArrays Ksh = True
supportsArrays Zsh = True
supportsArrays _ = False

isTrueAssignmentSource c =
    case c of
        DataString SourceChecked -> False
        DataString SourceDeclaration -> False
        DataArray SourceChecked -> False
        DataArray SourceDeclaration -> False
        _ -> True

modifiesVariable params token name =
    or $ map check flow
  where
    flow = getVariableFlow params token
    check t =
        case t of
            Assignment (_, _, n, source) -> isTrueAssignmentSource source && n == name
            _ -> False

isTestCommand t =
    case t of
        T_Condition {} -> True
        T_SimpleCommand {} -> t `isCommand` "test"
        T_Redirecting _ _ t -> isTestCommand t
        T_Annotation _ _ t -> isTestCommand t
        T_Pipeline _ _ [t] -> isTestCommand t
        _ -> False

-- Checks whether the current parent path is part of a condition
isCondition (x NE.:| xs) = foldr go (const False) xs x
  where
    go _ _ T_BatsTest{} = True -- count anything in a @test as conditional
    go parent go_rest child =
        getId child `elem` map getId (getConditionChildren parent) || go_rest parent
    getConditionChildren t =
        case t of
            T_AndIf _ left right -> [left]
            T_OrIf id left right -> [left]
            T_IfExpression id conditions elses -> concatMap (take 1 . reverse . fst) conditions
            T_WhileExpression id c l -> take 1 . reverse $ c
            T_UntilExpression id c l -> take 1 . reverse $ c
            _ -> []


return []
runTests =  $( [| $(forAllProperties) (quickCheckWithResult (stdArgs { maxSuccess = 1 }) ) |])
