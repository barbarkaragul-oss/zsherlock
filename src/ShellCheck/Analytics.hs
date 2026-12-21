{-
    Copyright 2012-2024 Vidar Holen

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
{-# LANGUAGE TemplateHaskell #-}
{-# LANGUAGE FlexibleContexts #-}
{-# LANGUAGE PatternGuards #-}
{-# LANGUAGE NondecreasingIndentation #-}
module ShellCheck.Analytics (checker, optionalChecks, ShellCheck.Analytics.runTests) where

import ShellCheck.AST
import ShellCheck.ASTLib
import ShellCheck.AnalyzerLib hiding (producesComments)
import ShellCheck.CFG
import qualified ShellCheck.CFGAnalysis as CF
import ShellCheck.Data
import ShellCheck.Fixer (applyFix)
import ShellCheck.Parser
import ShellCheck.Prelude
import ShellCheck.Interface
import ShellCheck.Regex

import Control.Arrow (first)
import Control.Monad
import Control.Monad.Identity
import Control.Monad.State
import Control.Monad.Writer hiding ((<>))
import Control.Monad.Reader
import Data.Array (listArray)
import Data.Char
import Data.Functor
import Data.Function (on)
import Data.List
import Data.Maybe
import Data.Ord
import Data.Semigroup
import Debug.Trace -- STRIP
import qualified Data.List.NonEmpty as NE
import qualified Data.Map.Strict as Map
import qualified Data.Map.Lazy as LazyMap
import qualified Data.Set as S
import Test.QuickCheck.All (forAllProperties)
import Test.QuickCheck.Test (quickCheckWithResult, stdArgs, maxSuccess)

-- Checks that are run on the AST root
treeChecks :: [Parameters -> Token -> [TokenComment]]
treeChecks = [
    nodeChecksToTreeCheck nodeChecks
    ,subshellAssignmentCheck
    ,checkQuotesInLiterals
    ,checkShebangParameters
    ,checkFunctionsUsedExternally
    ,checkUnusedAssignments
    ,checkUnpassedInFunctions
    ,checkArrayWithoutIndex
    ,checkShebang
    ,checkUnassignedReferences
    ,checkUncheckedCdPushdPopd
    ,checkArrayAssignmentIndices
    ,checkUseBeforeDefinition
    ,checkAliasUsedInSameParsingUnit
    ,checkArrayValueUsedAsIndex
    ]

checker spec params = mkChecker spec params treeChecks

mkChecker spec params checks =
    Checker {
        perScript = \(Root root) -> do
            tell $ concatMap (\f -> f params root) all,
        perToken = const $ return ()
    }
  where
    all = checks ++ optionals
    optionalKeys = asOptionalChecks spec
    optionals =
        if "all" `elem` optionalKeys
        then map snd optionalTreeChecks
        else mapMaybe (\c -> Map.lookup c optionalCheckMap) optionalKeys


checkList l t = concatMap (\f -> f t) l

-- Checks that are run on each node in the AST
runNodeAnalysis f p t = execWriter (doAnalysis (f p) t)

-- Perform multiple node checks in a single iteration over the tree
nodeChecksToTreeCheck checkList =
    runNodeAnalysis
        (\p t -> (mapM_ ((\ f -> f t) . (\ f -> f p))
            checkList))

nodeChecks :: [Parameters -> Token -> Writer [TokenComment] ()]
nodeChecks = [
    checkPipePitfalls
    ,checkForInQuoted
    ,checkForInLs
    ,checkShorthandIf
    ,checkDollarStar
    ,checkUnquotedDollarAt
    ,checkStderrRedirect
    ,checkUnquotedN
    ,checkNumberComparisons
    ,checkSingleBracketOperators
    ,checkDoubleBracketOperators
    ,checkLiteralBreakingTest
    ,checkConstantNullary
    ,checkDivBeforeMult
    ,checkArithmeticDeref
    ,checkArithmeticBadOctal
    ,checkComparisonAgainstGlob
    ,checkCaseAgainstGlob
    ,checkCommarrays
    ,checkOrNeq
    ,checkAndEq
    ,checkEchoWc
    ,checkConstantIfs
    ,checkPipedAssignment
    ,checkAssignAteCommand
    ,checkUuoeVar
    ,checkQuotedCondRegex
    ,checkForInCat
    ,checkFindExec
    ,checkValidCondOps
    ,checkGlobbedRegex
    ,checkTestRedirects
    ,checkBadParameterSubstitution
    ,checkPS1Assignments
    ,checkBackticks
    ,checkInexplicablyUnquoted
    ,checkTildeInQuotes
    ,checkLonelyDotDash
    ,checkSpuriousExec
    ,checkSpuriousExpansion
    ,checkDollarBrackets
    ,checkSshHereDoc
    ,checkGlobsAsOptions
    ,checkWhileReadPitfalls
    ,checkArithmeticOpCommand
    ,checkCharRangeGlob
    ,checkUnquotedExpansions
    ,checkSingleQuotedVariables
    ,checkRedirectToSame
    ,checkPrefixAssignmentReference
    ,checkLoopKeywordScope
    ,checkCdAndBack
    ,checkWrongArithmeticAssignment
    ,checkConditionalAndOrs
    ,checkFunctionDeclarations
    ,checkOverridingPath
    ,checkArrayAsString
    ,checkUnsupported
    ,checkMultipleAppends
    ,checkSuspiciousIFS
    ,checkShouldUseGrepQ
    ,checkTestArgumentSplitting
    ,checkConcatenatedDollarAt
    ,checkTildeInPath
    ,checkReadWithoutR
    ,checkCpLegacyR
    ,checkLoopVariableReassignment
    ,checkTrailingBracket
    ,checkReturnAgainstZero
    ,checkRedirectedNowhere
    ,checkUnmatchableCases
    ,checkSubshellAsTest
    ,checkSplittingInArrays
    ,checkRedirectionToNumber
    ,checkGlobAsCommand
    ,checkFlagAsCommand
    ,checkEmptyCondition
    ,checkPipeToNowhere
    ,checkForLoopGlobVariables
    ,checkSubshelledTests
    ,checkRedirectionToCommand
    ,checkDollarQuoteParen
    ,checkUselessBang
    ,checkTranslatedStringVariable
    ,checkModifiedArithmeticInRedirection
    ,checkBlatantRecursion
    ,checkBadTestAndOr
    ,checkAssignToSelf
    ,checkEqualsInCommand
    ,checkSecondArgIsComparison
    ,checkComparisonWithLeadingX
    ,checkCommandWithTrailingSymbol
    ,checkUnquotedParameterExpansionPattern
    ,checkBatsTestDoesNotUseNegation
    ,checkCommandIsUnreachable
    ,checkSpacefulnessCfg
    ,checkZshEmptyTestOperands
    ,checkOverwrittenExitCode
    ,checkUnnecessaryArithmeticExpansionIndex
    ,checkUnnecessaryParens
    ,checkPlusEqualsNumber
    ,checkExpansionWithRedirection
    ,checkUnaryTestA
    ,checkZshCaseItemSubshell
    ,checkZshArithmeticGlob
    ,checkZshMisplacedBang
    ,checkZshCopiedDefault
    ,checkZshShortestRepeat
    ]

optionalChecks = map fst optionalTreeChecks


prop_verifyOptionalExamples = all check optionalTreeChecks
  where
    check (desc, check) =
        verifyCodesTree check (cdId desc) (cdPositive desc)
        && verifyNotTree check (cdNegative desc)


optionalTreeChecks :: [(CheckDescription, (Parameters -> Token -> [TokenComment]))]
optionalTreeChecks = [
    (newCheckDescription {
        cdName = "quote-safe-variables",
        cdId = [2248],
        cdDescription = "Suggest quoting variables without metacharacters",
        cdPositive = "var=hello; echo $var",
        cdNegative = "var=hello; echo \"$var\""
    }, nodeChecksToTreeCheck [checkVerboseSpacefulnessCfg])

    ,(newCheckDescription {
        cdName = "avoid-nullary-conditions",
        cdId = [2243, 2244],
        cdDescription = "Suggest explicitly using -n in `[ $var ]`",
        cdPositive = "[ \"$var\" ] && [ \"$(cmd)\" ]",
        cdNegative = "[ -n \"$var\" ] && [ -n \"$(cmd)\" ]"
    }, nodeChecksToTreeCheck [checkNullaryExpansionTest])

    ,(newCheckDescription {
        cdName = "avoid-negated-conditions",
        cdId = [2335],
        cdDescription = "Suggest removing unnecessary comparison negations",
        cdPositive = "[ ! \"$var\" -eq 1 ]",
        cdNegative = "[ \"$var\" -ne 1 ]"
    }, nodeChecksToTreeCheck [checkUnnecessarilyInvertedTest])

    ,(newCheckDescription {
        cdName = "add-default-case",
        cdId = [2249],
        cdDescription = "Suggest adding a default case in `case` statements",
        cdPositive = "case $? in 0) echo 'Success';; esac",
        cdNegative = "case $? in 0) echo 'Success';; *) echo 'Fail' ;; esac"
    }, nodeChecksToTreeCheck [checkDefaultCase])

    ,(newCheckDescription {
        cdName = "require-variable-braces",
        cdId = [2250],
        cdDescription = "Suggest putting braces around all variable references",
        cdPositive = "var=hello; echo $var",
        cdNegative = "var=hello; echo ${var}"
    }, nodeChecksToTreeCheck [checkVariableBraces])

    ,(newCheckDescription {
        cdName = "check-unassigned-uppercase",
        cdId = [2154],
        cdDescription = "Warn when uppercase variables are unassigned",
        cdPositive = "echo $VAR",
        cdNegative = "VAR=hello; echo $VAR"
    }, checkUnassignedReferences' True)

    ,(newCheckDescription {
        cdName = "require-double-brackets",
        cdId = [2292],
        cdDescription = "Require [[ and warn about [ in Bash/Ksh",
        cdPositive = "[ -e /etc/issue ]",
        cdNegative = "[[ -e /etc/issue ]]"
    }, checkRequireDoubleBracket)

    ,(newCheckDescription {
        cdName = "require-double-equals",
        cdId = [2338],
        cdDescription = "Require == and warn about = in Bash tests",
        cdPositive = "[[ \"$x\" = \"$y\" ]]",
        cdNegative = "[[ \"$x\" == \"$y\" ]]"
    }, checkRequireDoubleEquals)

    ,(newCheckDescription {
        cdName = "check-set-e-suppressed",
        cdId = [2310, 2311],
        cdDescription = "Notify when set -e is suppressed during function invocation",
        cdPositive = "set -e; func() { cp *.txt ~/backup; rm *.txt; }; func && echo ok; x=$(func)",
        cdNegative = "set -e; func() { cp *.txt ~/backup; rm *.txt; }; func; echo ok; x=$(set -e; func)"
    }, checkSetESuppressed)

    ,(newCheckDescription {
        cdName = "check-extra-masked-returns",
        cdId = [2312],
        cdDescription = "Check for additional cases where exit codes are masked",
        cdPositive = "rm -r \"$(get_chroot_dir)/home\"",
        cdNegative = "set -e; dir=\"$(get_chroot_dir)\"; rm -r \"$dir/home\""
    }, checkExtraMaskedReturns)

    ,(newCheckDescription {
        cdName = "useless-use-of-cat",
        cdId = [2002],
        cdDescription = "Check for Useless Use Of Cat (UUOC)",
        cdPositive = "cat foo | grep bar",
        cdNegative = "grep bar foo"
    }, nodeChecksToTreeCheck [checkUuoc])
    ]

optionalCheckMap :: Map.Map String (Parameters -> Token -> [TokenComment])
optionalCheckMap = Map.fromList $ map item optionalTreeChecks
  where
    item (desc, check) = (cdName desc, check)

wouldHaveBeenGlob s = '*' `elem` s

verify :: (Parameters -> Token -> Writer [TokenComment] ()) -> String -> Bool
verify f s = checkNode f s == Just True

verifyNot :: (Parameters -> Token -> Writer [TokenComment] ()) -> String -> Bool
verifyNot f s = checkNode f s == Just False

verifyTree :: (Parameters -> Token -> [TokenComment]) -> String -> Bool
verifyTree f s = producesComments f s == Just True

verifyNotTree :: (Parameters -> Token -> [TokenComment]) -> String -> Bool
verifyNotTree f s = producesComments f s == Just False

-- Verify that applying all suggested fixes to the script gives the expected result
verifyTreeFix :: (Parameters -> Token -> [TokenComment]) -> String -> String -> Bool
verifyTreeFix f s expected = fixed == Just (lines expected)
  where
    fixed = do
        comments <- runAndGetComments f s
        let combinedFix = mconcat $ mapMaybe tcFix comments
        let scriptLines = lines s
        return $ applyFix combinedFix (listArray (1, length scriptLines) scriptLines)

checkCommand str f t@(T_SimpleCommand id _ (cmd:rest))
    | t `isCommand` str = f cmd rest
checkCommand _ _ _ = return ()

checkUnqualifiedCommand str f t@(T_SimpleCommand id _ (cmd:rest))
    | t `isUnqualifiedCommand` str = f cmd rest
checkUnqualifiedCommand _ _ _ = return ()

verifyCodes :: (Parameters -> Token -> Writer [TokenComment] ()) -> [Code] -> String -> Bool
verifyCodes f = verifyCodesTree (runNodeAnalysis f)

verifyCodesTree :: (Parameters -> Token -> [TokenComment]) -> [Code] -> String -> Bool
verifyCodesTree treeCheck l s =
    fmap sort codes == Just (sort l)
  where
    comments = runAndGetComments treeCheck s
    codes = map (cCode . tcComment) <$> comments

checkNode f = producesComments (runNodeAnalysis f)
producesComments :: (Parameters -> Token -> [TokenComment]) -> String -> Maybe Bool
producesComments f s = not . null <$> runAndGetComments f s

runAndGetComments f s = do
        let pr = pScript s
        root <- prRoot pr
        let spec = defaultSpec pr
        let params = makeParameters spec
        return $
            filterByAnnotation spec params $
                f params root

-- Copied from https://wiki.haskell.org/Edit_distance
dist :: Eq a => [a] -> [a] -> Int
dist a b
    = last (if lab == 0 then mainDiag
            else if lab > 0 then lowers !! (lab - 1)
                 else{- < 0 -}   uppers !! (-1 - lab))
    where mainDiag = oneDiag a b (head uppers) (-1 : head lowers)
          uppers = eachDiag a b (mainDiag : uppers) -- upper diagonals
          lowers = eachDiag b a (mainDiag : lowers) -- lower diagonals
          eachDiag a [] diags = []
          eachDiag a (bch:bs) (lastDiag:diags) = oneDiag a bs nextDiag lastDiag : eachDiag a bs diags
              where nextDiag = head (drop 1 diags)
          oneDiag a b diagAbove diagBelow = thisdiag
              where doDiag [] b nw n w = []
                    doDiag a [] nw n w = []
                    doDiag (ach:as) (bch:bs) nw n w = me : doDiag as bs me (drop 1 n) (drop 1 w)
                        where me = if ach == bch then nw else 1 + min3 (head w) nw (head n)
                    firstelt = 1 + head diagBelow
                    thisdiag = firstelt : doDiag a b firstelt diagAbove (drop 1 diagBelow)
          lab = length a - length b
          min3 x y z = if x < y then x else min y z

hasFloatingPoint params = shellType params == Ksh

-- helpers to build replacements
replaceStart id params n r =
    let tp = tokenPositions params
        (start, _) = tp Map.! id
        new_end = start {
            posColumn = posColumn start + n
        }
        depth = length $ getPath (parentMap params) (T_EOF id)
    in
    newReplacement {
        repStartPos = start,
        repEndPos = new_end,
        repString = r,
        repPrecedence = depth,
        repInsertionPoint = InsertAfter
    }
replaceEnd id params n r =
    let tp = tokenPositions params
        (_, end) = tp Map.! id
        new_start = end {
            posColumn = posColumn end - n
        }
        new_end = end {
            posColumn = posColumn end
        }
        depth = length $ getPath (parentMap params) (T_EOF id)
    in
    newReplacement {
        repStartPos = new_start,
        repEndPos = new_end,
        repString = r,
        repPrecedence = depth,
        repInsertionPoint = InsertBefore
    }
replaceToken id params r =
    let tp = tokenPositions params
        (start, end) = tp Map.! id
        depth = length $ getPath (parentMap params) (T_EOF id)
    in
    newReplacement {
        repStartPos = start,
        repEndPos = end,
        repString = r,
        repPrecedence = depth,
        repInsertionPoint = InsertBefore
    }

surroundWith id params s = fixWith [replaceStart id params 0 s, replaceEnd id params 0 s]
fixWith fixes = newFix { fixReplacements = fixes }

analyse f t = execState (doAnalysis f t) []

-- Make a map from functions to definition IDs
functions t = Map.fromList $ analyse findFunctions t
findFunctions (T_Function id _ _ name _)
    = modify ((name, id):)
findFunctions _ = return ()

-- Make a map from aliases to definition IDs
aliases t = Map.fromList $ analyse findAliases t
findAliases t@(T_SimpleCommand _ _ (_:args))
    | t `isUnqualifiedCommand` "alias" = mapM_ getAlias args
findAliases _ = return ()
getAlias arg =
    let string = onlyLiteralString arg
    in when ('=' `elem` string) $
        modify ((takeWhile (/= '=') string, getId arg):)

prop_checkEchoWc3 = verify checkEchoWc "n=$(echo $foo | wc -c)"
checkEchoWc _ (T_Pipeline id _ [a, b]) =
    when (acmd == ["echo", "${VAR}"]) $
        case bcmd of
            ["wc", "-c"] -> countMsg
            ["wc", "-m"] -> countMsg
            _ -> return ()
  where
    acmd = oversimplify a
    bcmd = oversimplify b
    countMsg = style id 2000 "See if you can use ${#variable} instead."
checkEchoWc _ _ = return ()

prop_checkPipedAssignment1 = verify checkPipedAssignment "A=ls | grep foo"
prop_checkPipedAssignment2 = verifyNot checkPipedAssignment "A=foo cmd | grep foo"
prop_checkPipedAssignment3 = verifyNot checkPipedAssignment "A=foo"
checkPipedAssignment _ (T_Pipeline _ _ (T_Redirecting _ _ (T_SimpleCommand id (_:_) []):_:_)) =
    warn id 2036 "If you wanted to assign the output of the pipeline, use a=$(b | c) ."
checkPipedAssignment _ _ = return ()

prop_checkAssignAteCommand1 = verify checkAssignAteCommand "A=ls -l"
prop_checkAssignAteCommand2 = verify checkAssignAteCommand "A=ls --sort=$foo"
prop_checkAssignAteCommand3 = verify checkAssignAteCommand "A=cat foo | grep bar"
prop_checkAssignAteCommand4 = verifyNot checkAssignAteCommand "A=foo ls -l"
prop_checkAssignAteCommand5 = verify checkAssignAteCommand "PAGER=cat grep bar"
prop_checkAssignAteCommand6 = verifyNot checkAssignAteCommand "PAGER=\"cat\" grep bar"
prop_checkAssignAteCommand7 = verify checkAssignAteCommand "here=pwd"
prop_checkAssignAteCommandZsh1 = verify checkAssignAteCommand "#!/bin/zsh\nhere=pwd"
prop_checkAssignAteCommandZsh2 = verifyNot checkAssignAteCommand "#!/bin/zsh\naction=mv"
prop_checkAssignAteCommandZsh3 = verify checkAssignAteCommand "#!/bin/bash\naction=mv"
checkAssignAteCommand params (T_SimpleCommand id [T_Assignment _ _ _ _ assignmentTerm] list) =
    -- Check if first word is intended as an argument (flag or glob).
    if firstWordIsArg list
    then
        err id 2037 "To assign the output of a command, use var=$(cmd) ."
    else
        -- Check if it's a known, unquoted command name.
        when (isCommonCommand $ getUnquotedLiteral assignmentTerm) $
            warn id 2209 "Use var=$(command) to assign output (or quote to assign string)."
  where
    isCommonCommand (Just s) = s `elem` commonCommands && (shellType params /= Zsh || s `elem` outputCommands)
    isCommonCommand _ = False
    -- zsh: in action=mv the name is meant, but in now=date it's the output
    outputCommands = ["date", "df", "id", "locale", "logname", "ls", "ps", "pwd", "tty", "uname", "who"]
    firstWordIsArg (head:_) = isGlob head || isUnquotedFlag head
    firstWordIsArg [] = False

checkAssignAteCommand _ _ = return ()

prop_checkArithmeticOpCommand1 = verify checkArithmeticOpCommand "i=i + 1"
prop_checkArithmeticOpCommand2 = verify checkArithmeticOpCommand "foo=bar * 2"
prop_checkArithmeticOpCommand3 = verifyNot checkArithmeticOpCommand "foo + opts"
checkArithmeticOpCommand _ (T_SimpleCommand id [T_Assignment {}] (firstWord:_)) =
    mapM_ check $ getGlobOrLiteralString firstWord
  where
    check op =
        when (op `elem` ["+", "-", "*", "/"]) $
            warn (getId firstWord) 2099 $
                "Use $((..)) for arithmetics, e.g. i=$((i " ++ op ++ " 2))"
checkArithmeticOpCommand _ _ = return ()

prop_checkWrongArit = verify checkWrongArithmeticAssignment "i=i+1"
prop_checkWrongArit2 = verify checkWrongArithmeticAssignment "n=2; i=n*2"
prop_checkWrongAritZsh1 = verify checkWrongArithmeticAssignment "#!/bin/zsh\nn=2; i=n*2"
prop_checkWrongAritZsh2 = verifyNot checkWrongArithmeticAssignment "#!/bin/zsh\ninteger i; n=2; i=n*2"
prop_checkWrongAritZsh3 = verifyNot checkWrongArithmeticAssignment "#!/bin/zsh\nf() { local -i count=3; count=count-1; }"
prop_checkWrongAritZsh4 = verifyNot checkWrongArithmeticAssignment "#!/bin/zsh\nsticky=(); BUFFER=sticky-note"
prop_checkWrongAritZsh5 = verify checkWrongArithmeticAssignment "#!/bin/zsh\na=1; b=2; c=a-b"
prop_checkWrongAritZshUnknownRight = verify checkWrongArithmeticAssignment
    "#!/bin/zsh\nqty=3; total=qty*unit_price"
prop_checkWrongAritZshConditionalInteger = verify checkWrongArithmeticAssignment
    "#!/bin/zsh\nif foo; then integer total; fi; qty=3; total=qty*2"
checkWrongArithmeticAssignment params (T_SimpleCommand id [T_Assignment assignId _ target _ val] []) =
  sequence_ $ do
    str <- getNormalString val
    var:op:_ <- matchRegex regex str
    guard $ S.member var references
    guard . not $ shellType params == Zsh && (isZshInteger || op == "-" && isName (drop (length var + 1) str))
    return . warn (getId val) 2100 $
        "Use $((..)) for arithmetics, e.g. i=$((i " ++ op ++ " 2))"
  where
    regex = mkRegex "^([_a-zA-Z][_a-zA-Z0-9]*)([+*-]).+$"
    references = S.fromList [name | Assignment (_, _, name, _) <- variableFlow params]

    -- zsh: the value of an integer is arithmetic
    isZshInteger = target `elem` zshIntegerParameters || fromMaybe False (do
        cfga <- cfgAnalysis params
        state <- CF.getIncomingState cfga assignId
        variable <- CF.variableInScope state target
        let properties = CF.variableProperties variable
        return $ not (null properties) && all (\p -> S.member CFVPInteger p || S.member CFVPFloat p) properties)
    -- foo-bar is a name if there's no bar
    isName rest = isVariableName rest && not (S.member rest references)

    getNormalString (T_NormalWord _ words) = do
        parts <- mapM getLiterals words
        return $ concat parts
    getNormalString _ = Nothing

    getLiterals (T_Literal _ s) = return s
    getLiterals (T_Glob _ s) = return s
    getLiterals _ = Nothing
checkWrongArithmeticAssignment _ _ = return ()


prop_checkUuoc1 = verify checkUuoc "cat foo | grep bar"
prop_checkUuoc2 = verifyNot checkUuoc "cat * | grep bar"
prop_checkUuoc3 = verify checkUuoc "cat \"$var\" | grep bar"
prop_checkUuoc3b = verifyNot checkUuoc "cat $var | grep bar"
prop_checkUuoc3c = verifyNot checkUuoc "cat \"${!var}\" | grep bar"
prop_checkUuoc4 = verifyNot checkUuoc "cat $var"
prop_checkUuoc5 = verifyNot checkUuoc "cat \"$@\""
prop_checkUuoc6 = verifyNot checkUuoc "cat -n | grep bar"
prop_checkUuocZsh = verifyNot checkUuoc "#!/bin/zsh\ncat \"${(@)files}\" | grep bar"
prop_checkUuocBashFlags = verify checkUuoc "cat \"${(@)files}\" | grep bar"
checkUuoc params (T_Pipeline _ _ (T_Redirecting _ _ cmd:_:_)) =
    checkCommand "cat" (const f) cmd
  where
    f [word] | not (mayBecomeMultipleArgsIn (shellType params == Zsh) word || isOption word) =
        style (getId word) 2002 "Useless cat. Consider 'cmd < file | ..' or 'cmd file | ..' instead."
    f _ = return ()
    isOption word = "-" `isPrefixOf` onlyLiteralString word
checkUuoc _ _ = return ()

prop_checkPipePitfalls3 = verify checkPipePitfalls "ls | grep -v mp3"
prop_checkPipePitfalls4 = verifyNot checkPipePitfalls "find . -print0 | xargs -0 foo"
prop_checkPipePitfalls5 = verifyNot checkPipePitfalls "ls -N | foo"
prop_checkPipePitfalls6 = verify checkPipePitfalls "find . | xargs foo"
prop_checkPipePitfalls7 = verifyNot checkPipePitfalls "find . -printf '%s\\n' | xargs foo"
prop_checkPipePitfalls8 = verify checkPipePitfalls "foo | grep bar | wc -l"
prop_checkPipePitfalls9 = verifyNot checkPipePitfalls "foo | grep -o bar | wc -l"
prop_checkPipePitfalls10 = verifyNot checkPipePitfalls "foo | grep -o bar | wc"
prop_checkPipePitfalls11 = verifyNot checkPipePitfalls "foo | grep bar | wc"
prop_checkPipePitfalls12 = verifyNot checkPipePitfalls "foo | grep -o bar | wc -c"
prop_checkPipePitfalls13 = verifyNot checkPipePitfalls "foo | grep bar | wc -c"
prop_checkPipePitfalls14 = verifyNot checkPipePitfalls "foo | grep -o bar | wc -cmwL"
prop_checkPipePitfalls15 = verifyNot checkPipePitfalls "foo | grep bar | wc -cmwL"
prop_checkPipePitfalls16 = verifyNot checkPipePitfalls "foo | grep -r bar | wc -l"
prop_checkPipePitfalls17 = verifyNot checkPipePitfalls "foo | grep -l bar | wc -l"
prop_checkPipePitfalls18 = verifyNot checkPipePitfalls "foo | grep -L bar | wc -l"
prop_checkPipePitfalls19 = verifyNot checkPipePitfalls "foo | grep -A2 bar | wc -l"
prop_checkPipePitfalls20 = verifyNot checkPipePitfalls "foo | grep -B999 bar | wc -l"
prop_checkPipePitfalls21 = verifyNot checkPipePitfalls "foo | grep --after-context 999 bar | wc -l"
prop_checkPipePitfalls22 = verifyNot checkPipePitfalls "foo | grep -B 1 --after-context 999 bar | wc -l"
prop_checkPipePitfalls23 = verifyNot checkPipePitfalls "ps -o pid,args -p $(pgrep java) | grep -F net.shellcheck.Test"
checkPipePitfalls _ (T_Pipeline id _ commands) = do
    for ["find", "xargs"] $
        \(find:xargs:_) ->
          let args = oversimplify xargs ++ oversimplify find
          in
            unless (any ($ args) [
                hasShortParameter '0',
                hasParameter "null",
                hasParameter "print0",
                hasParameter "printf"
              ]) $ warn (getId find) 2038
                      "Use 'find .. -print0 | xargs -0 ..' or 'find .. -exec .. +' to allow non-alphanumeric filenames."

    for ["ps", "grep"] $
        \(ps:grep:_) ->
            let
                psFlags = maybe [] (map snd . getAllFlags) $ getCommand ps
            in
                -- There are many ways to specify a pid: 1, -1, p 1, wup 1, -q 1, -p 1, --pid 1.
                -- For simplicity we only deal with the most canonical looking flags:
                unless (any (`elem` ["p", "pid", "q", "quick-pid"]) psFlags) $
                    info (getId ps) 2009 "Consider using pgrep instead of grepping ps output."

    for ["grep", "wc"] $
        \(grep:wc:_) ->
            let flagsGrep = maybe [] (map snd . getAllFlags) $ getCommand grep
                flagsWc = maybe [] (map snd . getAllFlags) $ getCommand wc
            in
                unless (any (`elem` ["l", "files-with-matches", "L", "files-without-matches", "o", "only-matching", "r", "R", "recursive", "A", "after-context", "B", "before-context"]) flagsGrep
                        || any (`elem` ["m", "chars", "w", "words", "c", "bytes", "L", "max-line-length"]) flagsWc
                        || null flagsWc) $
                    style (getId grep) 2126 "Consider using 'grep -c' instead of 'grep|wc -l'."

    didLs <- fmap or . sequence $ [
        for' ["ls", "grep"] $
            \x -> warn x 2010 "Don't use ls | grep. Use a glob or a for loop with a condition to allow non-alphanumeric filenames.",
        for' ["ls", "xargs"] $
            \x -> warn x 2011 "Use 'find .. -print0 | xargs -0 ..' or 'find .. -exec .. +' to allow non-alphanumeric filenames."
        ]
    unless didLs $ void $
        for ["ls", "?"] $
            \(ls:_) -> unless (hasShortParameter 'N' (oversimplify ls)) $
                info (getId ls) 2012 "Use find instead of ls to better handle non-alphanumeric filenames."
  where
    for l f =
        let indices = indexOfSublists l (map (headOrDefault "" . oversimplify) commands)
        in do
            mapM_ (f . (\ n -> take (length l) $ drop n commands)) indices
            return . not . null $ indices
    for' l f = for l (first f)
    first func (x:_) = func (getId $ getCommandTokenOrThis x)
    first _ _ = return ()
    hasShortParameter char = any (\x -> "-" `isPrefixOf` x && char `elem` x)
    hasParameter string =
        any (isPrefixOf string . dropWhile (== '-'))
checkPipePitfalls _ _ = return ()

indexOfSublists sub = f 0
  where
    f _ [] = []
    f n a@(r:rest) =
        let others = f (n+1) rest in
            if match sub a
              then n:others
              else others
    match ("?":r1) (_:r2) = match r1 r2
    match (x1:r1) (x2:r2) | x1 == x2 = match r1 r2
    match [] _ = True
    match _ _ = False


prop_checkShebangParameters1 = verifyTree checkShebangParameters "#!/usr/bin/env bash -x\necho cow"
prop_checkShebangParameters2 = verifyNotTree checkShebangParameters "#! /bin/sh  -l "
prop_checkShebangParameters3 = verifyNotTree checkShebangParameters "#!/usr/bin/env -S bash -x\necho cow"
prop_checkShebangParameters4 = verifyNotTree checkShebangParameters "#!/usr/bin/env --split-string bash -x\necho cow"
checkShebangParameters p (T_Annotation _ _ t) = checkShebangParameters p t
checkShebangParameters _ (T_Script _ (T_Literal id sb) _) =
    [makeComment ErrorC id 2096 "On most OS, shebangs can only specify a single parameter." | isMultiWord]
  where
    isMultiWord = length (words sb) > 2 && not (sb `matches` re)
    re = mkRegex "env +(-S|--split-string)"

prop_checkShebang1 = verifyNotTree checkShebang "#!/usr/bin/env bash -x\necho cow"
prop_checkShebang2 = verifyNotTree checkShebang "#! /bin/sh  -l "
prop_checkShebang3 = verifyTree checkShebang "ls -l"
prop_checkShebang4 = verifyNotTree checkShebang "#shellcheck shell=sh\nfoo"
prop_checkShebang5 = verifyTree checkShebang "#!/usr/bin/env ash"
prop_checkShebang6 = verifyNotTree checkShebang "#!/usr/bin/env ash\n# shellcheck shell=dash\n"
prop_checkShebang7 = verifyNotTree checkShebang "#!/usr/bin/env ash\n# shellcheck shell=sh\n"
prop_checkShebang8 = verifyTree checkShebang "#!bin/sh\ntrue"
prop_checkShebang9 = verifyNotTree checkShebang "# shellcheck shell=sh\ntrue"
prop_checkShebang10 = verifyNotTree checkShebang "#!foo\n# shellcheck shell=sh ignore=SC2239\ntrue"
prop_checkShebang11 = verifyTree checkShebang "#!/bin/sh/\ntrue"
prop_checkShebang12 = verifyTree checkShebang "#!/bin/sh/ -xe\ntrue"
prop_checkShebang13 = verifyNotTree checkShebang "#!/bin/busybox sh"
prop_checkShebang14 = verifyNotTree checkShebang "#!/bin/busybox sh\n# shellcheck shell=sh\n"
prop_checkShebang15 = verifyNotTree checkShebang "#!/bin/busybox sh\n# shellcheck shell=dash\n"
prop_checkShebang16 = verifyNotTree checkShebang "#!/bin/busybox ash"
prop_checkShebang17 = verifyNotTree checkShebang "#!/bin/busybox ash\n# shellcheck shell=dash\n"
prop_checkShebang18 = verifyNotTree checkShebang "#!/bin/busybox ash\n# shellcheck shell=sh\n"
checkShebang params (T_Annotation _ list t) =
    if any isOverride list then [] else checkShebang params t
  where
    isOverride (ShellOverride _) = True
    isOverride _ = False
checkShebang params (T_Script _ (T_Literal id sb) _) = execWriter $ do
    unless (shellTypeSpecified params) $ do
        when (null sb) $
            err id 2148 "Tips depend on target shell and yours is unknown. Add a shebang or a 'shell' directive."
        when (executableFromShebang sb == "ash") $
            warn id 2187 "Ash scripts will be checked as Dash. Add '# shellcheck shell=dash' to silence."
    unless (null sb) $ do
        unless ("/" `isPrefixOf` sb) $
            err id 2239 "Ensure the shebang uses an absolute path to the interpreter."
        when ("/" `isSuffixOf` head (words sb)) $
            err id 2246 "This shebang specifies a directory. Ensure the interpreter is a file."


prop_checkForInQuoted = verify checkForInQuoted "for f in \"$(ls)\"; do echo foo; done"
prop_checkForInQuoted2 = verifyNot checkForInQuoted "for f in \"$@\"; do echo foo; done"
prop_checkForInQuoted2a = verifyNot checkForInQuoted "for f in *.mp3; do echo foo; done"
prop_checkForInQuoted2b = verify checkForInQuoted "for f in \"*.mp3\"; do echo foo; done"
prop_checkForInQuoted3 = verify checkForInQuoted "for f in 'find /'; do true; done"
prop_checkForInQuoted4 = verify checkForInQuoted "for f in 1,2,3; do true; done"
prop_checkForInQuoted4a = verifyNot checkForInQuoted "for f in foo{1,2,3}; do true; done"
prop_checkForInQuoted5 = verify checkForInQuoted "for f in ls; do true; done"
prop_checkForInQuoted6 = verifyNot checkForInQuoted "for f in \"${!arr}\"; do true; done"
prop_checkForInQuotedZsh1 = verifyNot checkForInQuoted "#!/bin/zsh\nfor f in \"${(@k)map}\" \"${(f)lines}\"; do true; done"
prop_checkForInQuotedZsh2 = verifyNot checkForInQuoted "#!/bin/zsh\nfor k v in \"${(@kv)map}\"; do true; done"
prop_checkForInQuotedZsh4 = verifyNot checkForInQuoted "#!/bin/zsh\nfor w in \"${=list}\"; do true; done"
prop_checkForInQuotedZsh4b = verifyNot checkForInQuoted "#!/bin/zsh\nfor w in \"$=list\"; do true; done"
prop_checkForInQuotedZsh4c = verify checkForInQuoted "#!/bin/zsh\nfor w in \"${==list}\"; do true; done"
prop_checkForInQuotedZsh6 = verifyNot checkForInQuoted "#!/bin/zsh\nfor w in \"${(Z+n+)x}\"; do true; done"
prop_checkForInQuotedZsh7 = verifyNot checkForInQuoted "#!/bin/zsh\nfor x in \"${(q)@}\"; do true; done"
prop_checkForInQuotedZsh5 = verify checkForInQuoted "#!/bin/zsh\nfor w in \"${(j:@:)arr}\"; do true; done"
prop_checkForInQuotedZsh3 = verify checkForInQuoted "#!/bin/zsh\nfor f in \"$var\"; do true; done"
prop_checkForInQuotedBashFlags = verify checkForInQuoted "for f in \"${(@k)map}\"; do true; done"
prop_checkForInQuoted7 = verify checkForInQuoted "for f in ls, grep, mv; do true; done"
prop_checkForInQuoted8 = verify checkForInQuoted "for f in 'ls', 'grep', 'mv'; do true; done"
prop_checkForInQuoted9 = verifyNot checkForInQuoted "for f in 'ls,' 'grep,' 'mv'; do true; done"
checkForInQuoted params (T_ForIn _ f [T_NormalWord _ [word@(T_DoubleQuoted id list)]] _)
    | any willSplit list && not (mayBecomeMultipleArgsIn (shellType params == Zsh) word)
            || maybe False wouldHaveBeenGlob (getLiteralString word) =
        err id 2066 "Since you double quoted this, it will not word split, and the loop will only run once."
checkForInQuoted _ (T_ForIn _ f [T_NormalWord _ [T_SingleQuoted id _]] _) =
    warn id 2041 "This is a literal string. To run as a command, use $(..) instead of '..' . "
checkForInQuoted params (T_ForIn _ _ [single] _)
    | maybe False (',' `elem`) $ getUnquotedLiteral single =
        warn (getId single) 2042 "Use spaces, not commas, to separate loop elements."
    | not (willSplit single || mayBecomeMultipleArgsIn (shellType params == Zsh) single) =
        warn (getId single) 2043 "This loop will only ever run once. Bad quoting or missing glob/expansion?"
checkForInQuoted params (T_ForIn _ _ multiple _) =
    forM_ multiple $ \arg -> sequence_ $ do
        suffix <- getTrailingUnquotedLiteral arg
        string <- getLiteralString suffix
        guard $ "," `isSuffixOf` string
        return $
            warnWithFix (getId arg) 2258
                "The trailing comma is part of the value, not a separator. Delete or quote it."
                (fixWith [replaceEnd (getId suffix) params 1 ""])
checkForInQuoted _ _ = return ()

prop_checkForInCat1 = verify checkForInCat "for f in $(cat foo); do stuff; done"
prop_checkForInCat1a = verify checkForInCat "for f in `cat foo`; do stuff; done"
prop_checkForInCat2 = verify checkForInCat "for f in $(cat foo | grep lol); do stuff; done"
prop_checkForInCat2a = verify checkForInCat "for f in `cat foo | grep lol`; do stuff; done"
prop_checkForInCat3 = verifyNot checkForInCat "for f in $(cat foo | grep bar | wc -l); do stuff; done"
checkForInCat _ (T_ForIn _ f [T_NormalWord _ w] _) = mapM_ checkF w
  where
    checkF (T_DollarExpansion id [T_Pipeline _ _ r])
        | all isLineBased r =
            info id 2013 "To read lines rather than words, pipe/redirect to a 'while read' loop."
    checkF (T_Backticked id cmds) = checkF (T_DollarExpansion id cmds)
    checkF _ = return ()
    isLineBased cmd = any (cmd `isCommand`)
                        ["grep", "fgrep", "egrep", "sed", "cat", "awk", "cut", "sort"]
checkForInCat _ _ = return ()

prop_checkForInLs = verify checkForInLs "for f in $(ls *.mp3); do mplayer \"$f\"; done"
prop_checkForInLs2 = verify checkForInLs "for f in `ls *.mp3`; do mplayer \"$f\"; done"
prop_checkForInLs3 = verify checkForInLs "for f in `find / -name '*.mp3'`; do mplayer \"$f\"; done"
checkForInLs _ = try
  where
   try (T_ForIn _ f [T_NormalWord _ [T_DollarExpansion id [x]]] _) =
        check id f x
   try (T_ForIn _ f [T_NormalWord _ [T_Backticked id [x]]] _) =
        check id f x
   try _ = return ()
   check id f x =
    case oversimplify x of
      ("ls":n) ->
        let warntype = if any ("-" `isPrefixOf`) n then warn else err in
          warntype id 2045 "Iterating over ls output is fragile. Use globs."
      ("find":_) -> warn id 2044 "For loops over find output are fragile. Use find -exec or a while read loop."
      _ -> return ()


prop_checkFindExec1 = verify checkFindExec "find / -name '*.php' -exec rm {};"
prop_checkFindExec2 = verify checkFindExec "find / -exec touch {} && ls {} \\;"
prop_checkFindExec3 = verify checkFindExec "find / -execdir cat {} | grep lol +"
prop_checkFindExec4 = verifyNot checkFindExec "find / -name '*.php' -exec foo {} +"
prop_checkFindExec5 = verifyNot checkFindExec "find / -execdir bash -c 'a && b' \\;"
prop_checkFindExec6 = verify checkFindExec "find / -type d -execdir rm *.jpg \\;"
checkFindExec _ cmd@(T_SimpleCommand _ _ t@(h:r)) | cmd `isCommand` "find" = do
    c <- broken r False
    when c $
        let wordId = getId $ last t in
            err wordId 2067 "Missing ';' or + terminating -exec. You can't use |/||/&&, and ';' has to be a separate, quoted argument."

  where
    broken [] v = return v
    broken (w:r) v = do
        when v (mapM_ warnFor $ fromWord w)
        case getLiteralString w of
            Just "-exec" -> broken r True
            Just "-execdir" -> broken r True -- n.b. -execdir ;/+ is not defined in POSIX
            Just "-ok" -> broken r True      -- n.b. -ok + is not defined in POSIX
            Just "-okdir" -> broken r True   -- n.b. -okdir ;/+ is not defined in POSIX
            Just "+" -> broken r False
            Just ";" -> broken r False
            _ -> broken r v

    shouldWarn x =
      case x of
        T_DollarExpansion _ _ -> True
        T_Backticked _ _ -> True
        T_Glob _ _ -> True
        T_Extglob {} -> True
        _ -> False

    warnFor x =
        when(shouldWarn x) $
            info (getId x) 2014 "This will expand once before find runs, not per file found."

    fromWord (T_NormalWord _ l) = l
    fromWord _ = []
checkFindExec _ _ = return ()


prop_checkUnquotedExpansions1 = verify checkUnquotedExpansions "rm $(ls)"
prop_checkUnquotedExpansions1a = verify checkUnquotedExpansions "rm `ls`"
prop_checkUnquotedExpansions2 = verify checkUnquotedExpansions "rm foo$(date)"
prop_checkUnquotedExpansions3 = verify checkUnquotedExpansions "[ $(foo) == cow ]"
prop_checkUnquotedExpansions3a = verify checkUnquotedExpansions "[ ! $(foo) ]"
prop_checkUnquotedExpansions4 = verifyNot checkUnquotedExpansions "[[ $(foo) == cow ]]"
prop_checkUnquotedExpansions5 = verifyNot checkUnquotedExpansions "for f in $(cmd); do echo $f; done"
prop_checkUnquotedExpansions6 = verifyNot checkUnquotedExpansions "$(cmd)"
prop_checkUnquotedExpansions7 = verifyNot checkUnquotedExpansions "cat << foo\n$(ls)\nfoo"
prop_checkUnquotedExpansions8 = verifyNot checkUnquotedExpansions "set -- $(seq 1 4)"
prop_checkUnquotedExpansions9 = verifyNot checkUnquotedExpansions "echo foo `# inline comment`"
prop_checkUnquotedExpansions10 = verify checkUnquotedExpansions "#!/bin/sh\nexport var=$(val)"
prop_checkUnquotedExpansions11 = verifyNot checkUnquotedExpansions "ps -p $(pgrep foo)"
prop_checkUnquotedExpansions12 = verifyNot checkUnquotedExpansions "#!/bin/zsh\ncompadd $(cmd)\n_wanted tag expl 'thing' compadd -a - `cmd`\nnoglob _arguments $(__opts) '1:x'"
prop_checkUnquotedExpansions13 = verify checkUnquotedExpansions "#!/bin/bash\ncompadd $(cmd)"
prop_checkUnquotedExpansions14 = verify checkUnquotedExpansions "#!/bin/zsh\nsetopt globsubst\ncompadd $(cmd)"
prop_checkUnquotedExpansions15 = verify checkUnquotedExpansions "#!/bin/zsh\necho compadd $(cmd)"
prop_checkUnquotedExpansions16 = verify checkUnquotedExpansions "#!/bin/zsh\nrm $(cmd)"
prop_checkUnquotedExpansionsZshHereString = verifyNot checkUnquotedExpansions "#!/bin/zsh\ngp=$(sed 's/[()]//g' <<< `git_info`)\nsetopt shwordsplit globsubst\ncat <<< x$(cmd)"
prop_checkUnquotedExpansionsZshHereStringArg = verify checkUnquotedExpansions "#!/bin/zsh\ncat $(cmd) <<< x"
prop_checkUnquotedExpansionsZshCompletionArray = verifyNot checkUnquotedExpansions
    "#!/bin/zsh\nset -A \"$array_name\" $(_call_program modules list-modules)"
prop_checkUnquotedExpansionsZshCompletionArrayName = verify checkUnquotedExpansions
    "#!/bin/zsh\nset -A $(_call_program name get-array-name) entries"
prop_checkUnquotedExpansionsZshCompletionArrayScalar = verify checkUnquotedExpansions
    "#!/bin/zsh\nset -A items prefix$(_call_program foo bar)"
prop_checkUnquotedExpansionsZshCompletionArrayGlob = verify checkUnquotedExpansions
    "#!/bin/zsh\nsetopt globsubst; set -A items $(_call_program foo bar)"
prop_checkUnquotedExpansionsZshUnknownArraySource = verify checkUnquotedExpansions
    "#!/bin/zsh\nset -A items $(cat paths)"
checkUnquotedExpansions params =
    check
  where
    check t@(T_DollarExpansion _ c) = examine t c
    check t@(T_Backticked _ c) = examine t c
    check t@(T_DollarBraceCommandExpansion _ _ c) = examine t c
    check _ = return ()
    tree = parentMap params
    examine t contents =
        unless (null contents || shouldBeSplit t || isQuoteFree (shellType params) tree t || usedAsCommandName tree t || isZshCompletionWords t || isZshCompletionArrayData t || isZshHereStringWord t) $
            warn (getId t) 2046 "Quote this to prevent word splitting."

    -- zsh neither splits nor globs the word of a here-string, as in
    -- sed 's/x//' <<< $(cmd), even with shwordsplit or globsubst on
    isZshHereStringWord t = shellType params == Zsh &&
        case dropWhile isNormalWord (NE.tail $ getPath tree t) of
            T_HereString {} : _ -> True
            _ -> False
    isNormalWord T_NormalWord {} = True
    isNormalWord _ = False

    shouldBeSplit t =
        getCommandNameFromExpansion t `elem` [Just "seq", Just "pgrep"]

    -- zsh's completion commands take their candidates as separate words, as in
    -- compadd $(cmd) or _wanted tag expl 'thing' compadd $(cmd). zsh splits
    -- the output of $(...) into words but does not glob it, unless globsubst
    -- is on, so quoting it would turn all the candidates into one.
    isZshCompletionWords t = shellType params == Zsh && not (hasZshGlobSubst params) && fromMaybe False (do
        T_Redirecting _ _ (T_SimpleCommand _ _ words) <- getClosestCommand tree t
        let pathIds = map getId $ NE.toList $ getPath tree t
        let before = map (fromMaybe "" . getLiteralString) $ takeWhile (\w -> getId w `notElem` pathIds) words
        name : rest <- return $ dropWhile (`elem` zshPrecommandModifiers) before
        return $ name `elem` completionCommands
            || name `elem` ["_wanted", "_requested", "_all_labels", "_next_label"] && any (`elem` completionCommands) rest)
    completionCommands = ["compadd", "_arguments", "_values", "_describe", "_alternative", "_multi_parts", "_sep_parts"]

    -- set -A consumes an array name followed by separate elements. Completion
    -- producers use this to return lists of candidate words. Check the data
    -- operand itself so quoting advice still applies to the destination name
    -- and to substitutions joined to other text.
    isZshCompletionArrayData t = isNativeZsh params &&
        getCommandNameFromExpansion t == Just "_call_program" && fromMaybe False (do
            T_NormalWord wordId [part] <- Map.lookup (getId t) tree
            guard $ getId t == getId part
            argv <- getClosestCommand tree t >>= getCommandArgv
            let name = getLiteralStringDef ""
            cmd : flag : _ : values <- return $ dropWhile ((`elem` zshPrecommandModifiers) . name) argv
            return $ name cmd == "set" && name flag == "-A" && any ((== wordId) . getId) values)


prop_checkRedirectToSame = verify checkRedirectToSame "cat foo > foo"
prop_checkRedirectToSame2 = verify checkRedirectToSame "cat lol | sed -e 's/a/b/g' > lol"
prop_checkRedirectToSame3 = verifyNot checkRedirectToSame "cat lol | sed -e 's/a/b/g' > foo.bar && mv foo.bar lol"
prop_checkRedirectToSame4 = verifyNot checkRedirectToSame "foo /dev/null > /dev/null"
prop_checkRedirectToSame5 = verifyNot checkRedirectToSame "foo > bar 2> bar"
prop_checkRedirectToSame6 = verifyNot checkRedirectToSame "echo foo > foo"
prop_checkRedirectToSame7 = verifyNot checkRedirectToSame "sed 's/foo/bar/g' file | sponge file"
prop_checkRedirectToSame8 = verifyNot checkRedirectToSame "while read -r line; do _=\"$fname\"; done <\"$fname\""
prop_checkRedirectToSame9 = verifyNot checkRedirectToSame "while read -r line; do cat < \"$fname\"; done <\"$fname\""
prop_checkRedirectToSame10 = verifyNot checkRedirectToSame "mapfile -t foo <foo"
prop_checkRedirectToSameZsh1 = verifyNot checkRedirectToSame "#!/bin/zsh\nprint demo > demo"
prop_checkRedirectToSameZsh2 = verifyNot checkRedirectToSame "#!/bin/zsh\nstty -ixon <$TTY >$TTY"
prop_checkRedirectToSameZsh3 = verify checkRedirectToSame "#!/bin/zsh\nsort $file > $file"
prop_checkRedirectToSameZsh4 = verify checkRedirectToSame "#!/bin/bash\nprint demo > demo"
prop_checkRedirectToSameZshPrintPipeline = verify checkRedirectToSame
    "#!/bin/zsh\nsort demo | print marker > demo"
prop_checkRedirectToSameZshPrintFunction = verify checkRedirectToSame
    "#!/bin/zsh\nprint() { cat \"$1\"; }; print demo > demo"
checkRedirectToSame params s@(T_Pipeline _ _ list) =
    mapM_ (\l -> (mapM_ (\x -> doAnalysis (checkOccurrences x) l) (getAllRedirs list))) list
  where
    note x = makeComment InfoC x 2094
                "Make sure not to read and write the same file in the same pipeline."
    checkOccurrences t@(T_NormalWord exceptId x) u@(T_NormalWord newId y) |
        exceptId /= newId
                && x == y
                && not (isInput t && isInput u)
                && not (isOutput t && isOutput u)
                && not (special t)
                && not (any isHarmlessCommand [t,u])
                && not (any containsAssignment [u]) = do
            addComment $ note newId
            addComment $ note exceptId
    checkOccurrences _ _ = return ()
    getAllRedirs = concatMap (\t ->
        case t of
            T_Redirecting _ ls _ -> concatMap getRedirs ls
            _ -> [])
    getRedirs (T_FdRedirect _ _ (T_IoFile _ op file)) =
            case op of T_Greater _ -> [file]
                       T_Less _    -> [file]
                       T_DGREAT _  -> [file]
                       _ -> []
    getRedirs _ = []
    special x = "/dev/" `isPrefixOf` concat (oversimplify x) || isZsh && isTty x
    isZsh = shellType params == Zsh
    isTty x =
        case getWordParts x of
            [T_DollarBraced _ _ l] -> concat (oversimplify l) == "TTY"
            _ -> False
    isInput t =
        case NE.tail $ getPath (parentMap params) t of
            T_IoFile _ op _:_ ->
                case op of
                    T_Less _  -> True
                    _ -> False
            _ -> False
    isOutput t =
        case NE.tail $ getPath (parentMap params) t of
            T_IoFile _ op _:_ ->
                case op of
                    T_Greater _  -> True
                    T_DGREAT _ -> True
                    _ -> False
            _ -> False
    isHarmlessCommand arg = fromMaybe False $ do
        cmd <- getClosestCommand (parentMap params) arg
        name <- getCommandBasename cmd
        return $ name `elem` ["echo", "mapfile", "printf", "sponge"]
            || isZsh && name == "print" && not (isInput arg || isOutput arg)
                && not (S.member name $ definedNames params)
    containsAssignment arg = fromMaybe False $ do
        cmd <- getClosestCommand (parentMap params) arg
        return $ isAssignment cmd

checkRedirectToSame _ _ = return ()


prop_checkShorthandIf  = verify checkShorthandIf "[[ ! -z file ]] && scp file host || rm file"
prop_checkShorthandIf2 = verifyNot checkShorthandIf "[[ ! -z file ]] && { scp file host || echo 'Eek'; }"
prop_checkShorthandIf3 = verifyNot checkShorthandIf "foo && bar || echo baz"
prop_checkShorthandIf4 = verifyNot checkShorthandIf "foo && a=b || a=c"
prop_checkShorthandIf5 = verifyNot checkShorthandIf "foo && rm || printf b"
prop_checkShorthandIf6 = verifyNot checkShorthandIf "if foo && bar || baz; then true; fi"
prop_checkShorthandIf7 = verifyNot checkShorthandIf "while foo && bar || baz; do true; done"
prop_checkShorthandIf8 = verify checkShorthandIf "if true; then foo && bar || baz; fi"
prop_checkShorthandIf9 = verifyNot checkShorthandIf "foo && [ -x /file ] || bar"
prop_checkShorthandIf10 = verifyNot checkShorthandIf "foo && bar || true"
prop_checkShorthandIf11 = verify checkShorthandIf "foo && bar || false"
prop_checkShorthandIfZsh1 = verifyNot checkShorthandIf "#!/bin/zsh\nfoo && { bar; ((1)); } || baz"
prop_checkShorthandIfZsh2 = verifyNot checkShorthandIf "#!/bin/zsh\nfoo && { bar; true } || baz"
prop_checkShorthandIfZsh3 = verify checkShorthandIf "#!/bin/zsh\nfoo && { ((1)); bar; } || baz"
prop_checkShorthandIfZsh4 = verify checkShorthandIf "#!/bin/zsh\nfoo && { bar; ((0)); } || baz"
prop_checkShorthandIfZsh5 = verify checkShorthandIf "#!/bin/bash\nfoo && { bar; ((1)); } || baz"
prop_checkShorthandIfZsh6 = verifyNot checkShorthandIf "#!/bin/zsh\n[[ $x ]] && local dir=$x || foo"
prop_checkShorthandIfZsh7 = verify checkShorthandIf "#!/bin/zsh\n(( x )) && functions[y]=$z || unfunction y"
prop_checkShorthandIfZsh8 = verifyNot checkShorthandIf "#!/bin/zsh\n(( x )) && { foo; builtin print y; } || bar"
prop_checkShorthandIfZsh9 = verifyNot checkShorthandIf "#!/bin/zsh\n(( x )) && unsetopt prompt_cr || setopt prompt_cr"
prop_checkShorthandIfZsh16 = verify checkShorthandIf "#!/bin/zsh\n(( x )) && list[$y]=\"$z\" || unset x"
prop_checkShorthandIfZsh17 = verifyNot checkShorthandIf "#!/bin/zsh\n(( x )) && builtin print -r -- \"No such $1\" || foo"
prop_checkShorthandIfZsh19 = verifyNot checkShorthandIf "#!/bin/zsh\n[[ $1 == '-q' ]] && local -i q=1 || local -i q=0"
prop_checkShorthandIfZsh20 = verifyNot checkShorthandIf "#!/bin/zsh\ntypeset -A ZINIT; (( x )) && ZINIT[bkp-y]=\"$z\" || unset 'ZINIT[bkp-y]'"
prop_checkShorthandIfZsh21 = verify checkShorthandIf "#!/bin/zsh\n(( x )) && functions[y]=$z || unfunction y"
prop_checkShorthandIfZsh18 = verify checkShorthandIf "#!/bin/zsh\n(( x )) && print -v \"$y\" z || foo"
prop_checkShorthandIfZsh10 = verifyNot checkShorthandIf "#!/bin/zsh\nfoo && return || bar"
prop_checkShorthandIfZsh11 = verify checkShorthandIf "#!/bin/zsh\nfoo && x=$(bar) || baz"
prop_checkShorthandIfZsh12 = verify checkShorthandIf "#!/bin/zsh\nfoo && alias x || baz"
prop_checkShorthandIfZsh13 = verify checkShorthandIf "#!/bin/zsh\nprint() { false; }; foo && print y || baz"
prop_checkShorthandIfZsh14 = verify checkShorthandIf "#!/bin/zsh\nfoo && x=1 bar || baz"
prop_checkShorthandIfZsh15 = verify checkShorthandIf "#!/bin/bash\nfoo && local x=1 || bar"
prop_checkShorthandIfZshRedirect = verify checkShorthandIf
    "#!/bin/zsh\nfoo && { true > /missing/dir/log; } || baz"
prop_checkShorthandIfZshShadow = verify checkShorthandIf
    "#!/bin/zsh\ntrue() { return 1; }; foo && { true; } || baz"
prop_checkShorthandIfZshNumericOutput = verify checkShorthandIf
    "#!/bin/zsh\nready && printf '%d\\n' \"$value\" || recover"
prop_checkShorthandIfZshNumericPrint = verify checkShorthandIf
    "#!/bin/zsh\nready && print -f '%d\\n' \"$value\" || recover"
prop_checkShorthandIfZshReadonlyAssignment = verify checkShorthandIf
    "#!/bin/zsh\nreadonly value=old; ready && value=new || recover"
prop_checkShorthandIfZshInvalidLocal = verify checkShorthandIf
    "#!/bin/zsh\nf() { ready && local -i value='(' || recover; }; f"
prop_checkShorthandIfZshInvalidOption = verify checkShorthandIf
    "#!/bin/zsh\nready && setopt \"$option\" || recover"
prop_checkShorthandIfZshMisspelledOption = verify checkShorthandIf
    "#!/bin/zsh\nready && setopt promtp_cr || recover"
prop_checkShorthandIfZshReadonlyUnset = verify checkShorthandIf
    "#!/bin/zsh\nreadonly filename=config; ready && unset filename || recover"
prop_checkShorthandIfZshReadonlyNumeric = verify checkShorthandIf
    "#!/bin/zsh\ntypeset -ir count=1; ready && typeset -i count=2 || recover"
prop_checkShorthandIfZshReadonlyElement = verify checkShorthandIf
    "#!/bin/zsh\ntypeset -Ar settings=( [mode]=old ); ready && settings[mode]=new || recover"
prop_checkShorthandIfZshPrintText = verifyNot checkShorthandIf
    "#!/bin/zsh\nready && builtin print \"Updating $REPLY\" || recover"
prop_checkShorthandIfZshDynamicPrint = verify checkShorthandIf
    "#!/bin/zsh\nprint_flag=-v; ready && print $print_flag 'two words' || recover"
checkShorthandIf params x@(T_OrIf _ (T_AndIf id _ b) (T_Pipeline _ _ t))
        | not (isOk t || inCondition) && not (isTestCommand b) && not (isZsh && alwaysSucceeds b) =
    info id 2015 "Note that A && B || C is not if-then-else. C may run when A is true."
  where
    isOk [t] = isAssignment t || fromMaybe False (do
        name <- getCommandBasename t
        return $ name `elem` ["echo", "exit", "return", "printf", "true", ":"])
    isOk _ = False
    inCondition = isCondition $ getPath (parentMap params) x
    isZsh = shellType params == Zsh
    -- Keep the exemption for simple assignments and fixed, low-risk builtins.
    -- Formatting, options, and integer or indexed assignments may fail.
    alwaysSucceeds t =
        case t of
            T_Pipeline _ [] [T_Redirecting _ [] cmd] -> alwaysSucceeds cmd
            T_BraceGroup _ list@(_:_) -> alwaysSucceeds $ last list
            T_AndIf {} -> False
            T_Arithmetic _ (TA_Sequence _ [TA_Expansion _ [T_Literal _ n]]) -> all isDigit n && any (/= '0') n
            T_SimpleCommand _ assignments@(_:_) [] -> all plainAssignment assignments
            T_SimpleCommand id [] argv -> fromMaybe False $ do
                cmd:args <- return $ dropWhile ((`elem` [Just "builtin", Just "noglob"]) . getUnquotedLiteral) argv
                name <- getUnquotedLiteral cmd
                return $ not (S.member name $ definedNames params) && case name of
                    "alias" -> not (null args) && all ((\s -> '=' `elem` drop 1 s) . getLiteralStringDef "_") args
                    _ | name `elem` ["local", "typeset", "declare"] -> plainDeclaration id args
                    _ | name `elem` ["return", "exit"] -> null args
                    "print" -> simplePrint args
                    "echo" -> all simpleOutput args
                    _ | name `elem` ["setopt", "unsetopt"] -> not (null args) && all knownOption args
                    "unset" -> not (null args) && all (canUnset id) args
                    _ -> name `elem` ["true", ":"] && not (any runsCommands args)
            _ -> False

    plainAssignment (T_Assignment id Assign name [] value) =
        not (runsCommands value || readonlyAt id name || integerAt id name)
        && name `notElem` zshIntegerParameters
    plainAssignment (T_Assignment id Assign name [key] value) =
        S.member name associativeArrays && name `notElem` zshAssociativeArrays
        && not (readonlyAt id name || runsCommands value)
        && maybe False (not . null) (getLiteralString key)
    plainAssignment _ = False
    associativeArrays = S.fromList $ getAssociativeArrays (rootNode params)
    readonlyAt id name = fromMaybe False $ do
        analysis <- cfgAnalysis params
        state <- CF.getIncomingState analysis id
        CF.variableMustBeDeclaredReadonly state name
    integerAt id name = fromMaybe False $ do
        analysis <- cfgAnalysis params
        state <- CF.getIncomingState analysis id
        CF.variableMayBeDeclaredInteger state name
    canUnset id arg = maybe False (\name -> isVariableName name && not (readonlyAt id name)) (getLiteralString arg)

    -- The spelling alone is insufficient: setopt returns failure on a typo.
    knownOption arg = fromMaybe False $ do
        name <- map toLower . filter (/= '_') <$> getLiteralString arg
        return $ name `S.member` optionNames || maybe False (`S.member` optionNames) (stripPrefix "no" name)
    optionNames = S.fromList
        ["allexport", "braceccl", "clobber", "equals", "errexit", "extendedglob", "glob", "globassign",
         "globsubst", "ksharrays", "localoptions", "localtraps", "multios", "nomatch", "pipefail",
         "promptcr", "promptsp", "promptsubst", "shoptionletters", "shwordsplit", "unset", "xtrace"]

    plainDeclaration id args =
        let (flags, assignments) = span isFlag args
            letters = concatMap (maybe "?" (drop 1) . getLiteralString) flags
            (numeric, other) = partition (`elem` "iEF") letters
        in not (null assignments) && case numeric of
            [] -> all (`elem` "gxrlu") other && not (all (`elem` other) "lu") && all plainAssignment assignments
            [_] -> all (`elem` "gxr") other && all (isNumberAssignment id) assignments
            _ -> False
    isNumberAssignment id arg = case arg of
        T_Assignment _ Assign name [] value ->
            not (readonlyAt id name) && name `notElem` zshIntegerParameters
                && maybe False (\s -> not (null s) && all isDigit s) (getLiteralString value)
        _ -> False

    -- Expansion before -- could supply options such as -v or -f.
    simplePrint args =
        case break ((== Just "--") . getLiteralString) args of
            (before, _:after) -> all simpleOutput before && all printData after
            (before, []) -> all simpleOutput before
    simpleOutput arg = case getLiteralString arg of
        Just ('-':flags@(_:_)) -> all (`elem` "rnl") flags
        Just _ -> True
        -- "No such $1" can't be an option
        Nothing -> case getWordParts arg of
            T_Literal _ (c:_):_ -> c /= '-' && printData arg
            _ -> False
    printData arg = not (runsCommands arg) && (not (unsetsZshUnset params) || isJust (getLiteralString arg))
    runsCommands x = not . null . execWriter $ doAnalysis (\y -> when (isCommandExpansion y) $ tell [()]) x
    isCommandExpansion x =
        case x of
            T_DollarExpansion {} -> True
            T_Backticked {} -> True
            T_DollarBraceCommandExpansion {} -> True
            T_ProcSub {} -> True
            _ -> False
checkShorthandIf _ _ = return ()


prop_checkDollarStar = verify checkDollarStar "for f in $*; do ..; done"
prop_checkDollarStar2 = verifyNot checkDollarStar "a=$*"
prop_checkDollarStar3 = verifyNot checkDollarStar "[[ $* = 'a b' ]]"
prop_checkDollarStar4 = verify checkDollarStar "for f in ${var[*]}; do ..; done"
prop_checkDollarStar5 = verify checkDollarStar "ls ${*//foo/bar}"
prop_checkDollarStar6 = verify checkDollarStar "ls ${var[*]%%.*}"
prop_checkDollarStar7 = verify checkDollarStar "ls ${*}"
prop_checkDollarStar8 = verifyNot checkDollarStar "ls ${#*}"
prop_checkDollarStar9 = verify checkDollarStar "ls ${arr[*]}"
prop_checkDollarStar10 = verifyNot checkDollarStar "ls ${#arr[*]}"
prop_checkDollarStar11 = verifyNot checkDollarStar "#!/bin/zsh\nls $* ${arr[*]}"
-- zsh expands unquoted $* to the parameters without splitting them
checkDollarStar p _ | isNativeZsh p = return ()
checkDollarStar p t@(T_NormalWord _ [T_DollarBraced id _ l])
        | not (isStrictlyQuoteFree (shellType p) (parentMap p) t) = do
      let str = concat (oversimplify l)
      when ("*" `isPrefixOf` str) $
            warn id 2048 "Use \"$@\" (with quotes) to prevent whitespace problems."
      when ("[*]" `isPrefixOf` (getBracedModifier str) && isVariableChar (headOrDefault '!' str)) $
            warn id 2048 "Use \"${array[@]}\" (with quotes) to prevent whitespace problems."

checkDollarStar _ _ = return ()


prop_checkUnquotedDollarAt = verify checkUnquotedDollarAt "ls $@"
prop_checkUnquotedDollarAt1 = verifyNot checkUnquotedDollarAt "ls ${#@}"
prop_checkUnquotedDollarAt2 = verify checkUnquotedDollarAt "ls ${foo[@]}"
prop_checkUnquotedDollarAt3 = verifyNot checkUnquotedDollarAt "ls ${#foo[@]}"
prop_checkUnquotedDollarAt4 = verifyNot checkUnquotedDollarAt "ls \"$@\""
prop_checkUnquotedDollarAt5 = verifyNot checkUnquotedDollarAt "ls ${foo/@/ at }"
prop_checkUnquotedDollarAt6 = verifyNot checkUnquotedDollarAt "a=$@"
prop_checkUnquotedDollarAt7 = verify checkUnquotedDollarAt "for f in ${var[@]}; do true; done"
prop_checkUnquotedDollarAt8 = verifyNot checkUnquotedDollarAt "echo \"${args[@]:+${args[@]}}\""
prop_checkUnquotedDollarAt9 = verifyNot checkUnquotedDollarAt "echo ${args[@]:+\"${args[@]}\"}"
prop_checkUnquotedDollarAt10 = verifyNot checkUnquotedDollarAt "echo ${@+\"$@\"}"
prop_checkUnquotedDollarAt11 = verifyNot checkUnquotedDollarAt "#!/bin/zsh\nls $@ ${foo[@]}"
-- zsh doesn't split the elements again
checkUnquotedDollarAt p _ | isNativeZsh p = return ()
checkUnquotedDollarAt p word@(T_NormalWord _ parts) | not $ isStrictlyQuoteFree (shellType p) (parentMap p) word =
    forM_ (find isArrayExpansion parts) $ \x ->
        unless (isQuotedAlternativeReference x) $
            err (getId x) 2068
                "Double quote array expansions to avoid re-splitting elements."
checkUnquotedDollarAt _ _ = return ()

prop_checkConcatenatedDollarAt1 = verify checkConcatenatedDollarAt "echo \"foo$@\""
prop_checkConcatenatedDollarAt2 = verify checkConcatenatedDollarAt "echo ${arr[@]}lol"
prop_checkConcatenatedDollarAt3 = verify checkConcatenatedDollarAt "echo $a$@"
prop_checkConcatenatedDollarAt4 = verifyNot checkConcatenatedDollarAt "echo $@"
prop_checkConcatenatedDollarAt5 = verifyNot checkConcatenatedDollarAt "echo \"${arr[@]}\""
prop_checkConcatenatedDollarAt6 = verifyNot checkConcatenatedDollarAt $ unlines ["echo \"${@}\"\\", "    | cat"]
prop_checkConcatenatedDollarAt7 = verifyNot checkConcatenatedDollarAt $ unlines ["echo \"${arr[@]}\"\\", "    other"]
prop_checkConcatenatedDollarAt8 = verify checkConcatenatedDollarAt "echo \"$@\"''"
prop_checkConcatenatedDollarAt9 = verifyNot checkConcatenatedDollarAt "#!/bin/zsh\nsetopt \"prompt${^prompt_opts[@]}\""
prop_checkConcatenatedDollarAt10 = verify checkConcatenatedDollarAt "#!/bin/zsh\necho \"foo${arr[@]}\""
prop_checkConcatenatedDollarAtZsh11 = verifyNot checkConcatenatedDollarAt "#!/bin/zsh\necho \"%$^jobs[@]\" \"x ${(j:, :)arr[@]} ${(pj:$s:)arr[@]:t} ${(F)arr[@]}\""
prop_checkConcatenatedDollarAtZsh13 = verifyNot checkConcatenatedDollarAt
    "#!/bin/zsh\n_fzf_complete -- \"$@$suffix\" \"$@$a$b\"\nzpty -w worker \"$@\"$'\\0'"
prop_checkConcatenatedDollarAtZshOtherSuffix = verify checkConcatenatedDollarAt
    "#!/bin/zsh\nzip dest \"$@$extension\""
prop_checkConcatenatedDollarAtZsh14 = verify checkConcatenatedDollarAt "#!/bin/zsh\nfoo \"$@.txt\""
prop_checkConcatenatedDollarAtZsh15 = verify checkConcatenatedDollarAt "#!/bin/zsh\nfoo \"$dir/$@\""
prop_checkConcatenatedDollarAtZsh16 = verify checkConcatenatedDollarAt "#!/bin/bash\nfoo \"$@$suffix\""
prop_checkConcatenatedDollarAtZsh17 = verifyNot checkConcatenatedDollarAt "#!/bin/zsh\necho \"x${tags[@]:+, more}\""
prop_checkConcatenatedDollarAtZsh18 = verify checkConcatenatedDollarAt "#!/bin/zsh\necho \"x${tags[@]:-none}\""
prop_checkConcatenatedDollarAtZsh12 = verify checkConcatenatedDollarAt "#!/bin/zsh\necho \"x ${(kv)arr[@]}\""
checkConcatenatedDollarAt p word@T_NormalWord {}
    | not $ isQuoteFree (shellType p) (parentMap p) word
    || null (drop 1 parts) =
        mapM_ for array
  where
    -- Escaped linefeeds can leave empty unquoted literals in the word.
    parts = filter hasContent $ getWordParts word
    hasContent (T_Literal _ "") = False
    hasContent _ = True
    array = find isArrayExpansion parts
    for t = unless (isZshRcExpand t || isZshJoin t || isZshSuffixed || isZshAlternative t) $
        err (getId t) 2145 "Argument mixes string and array. Use * or separate argument."
    -- zsh: ${^array} combines the text with each element, as in "prompt${^opts[@]}"
    isZshRcExpand t = shellType p == Zsh &&
        case t of
            T_DollarBraced _ _ l -> "^" `isPrefixOf` concat (oversimplify l)
            _ -> False
    -- These APIs attach a completion fragment or a frame delimiter to the
    -- last word. Other commands may expect the suffix on every element.
    isZshSuffixed = shellType p == Zsh && fromMaybe False (do
        first : rest@(_:_) <- return parts
        guard $ isArrayExpansion first
        cmd <- getClosestCommand (parentMap p) word >>= getCommandName
        return $ case cmd of
            "_fzf_complete" -> all isExpansion rest
            "__fzf_generic_path_completion" -> all isExpansion rest
            "zpty" -> case rest of
                [end@T_DollarSingleQuoted {}] -> getLiteralString end == Just "\0"
                _ -> False
            _ -> False)
    isExpansion x =
        case x of
            T_DollarBraced {} -> not $ isArrayExpansion x
            T_DollarExpansion {} -> True
            T_DollarSingleQuoted {} -> True
            _ -> False
    -- zsh: ${array[@]:+text} is the text, if there are any elements
    isZshAlternative t = shellType p == Zsh &&
        case t of
            T_DollarBraced _ _ l -> any (`isPrefixOf` getBracedModifier (concat $ oversimplify l)) ["[@]:+", "[@]+", "[*]:+", ":+", "+"]
            _ -> False
    -- zsh: "${(j:, :)array[@]}" and "${(F)array[@]}" are strings
    isZshJoin t = shellType p == Zsh &&
        case t of
            T_DollarBraced _ _ l -> case concat (oversimplify l) of
                '(':rest -> any (`elem` "jF") $ zshFlagLetters rest
                _ -> False
            _ -> False
checkConcatenatedDollarAt _ _ = return ()

prop_checkArrayAsString1 = verify checkArrayAsString "a=$@"
prop_checkArrayAsString2 = verify checkArrayAsString "a=\"${arr[@]}\""
prop_checkArrayAsString3 = verify checkArrayAsString "a=*.png"
prop_checkArrayAsString4 = verify checkArrayAsString "a={1..10}"
prop_checkArrayAsString5 = verifyNot checkArrayAsString "a='*.gif'"
prop_checkArrayAsString6 = verifyNot checkArrayAsString "a=$*"
prop_checkArrayAsString7 = verifyNot checkArrayAsString "a=( $@ )"
prop_checkArrayAsString8 = verifyNot checkArrayAsString "#!/bin/zsh\nlocal p=\"${(j:*:)parts[@]}*\" q=\"${(F)lines[@]}\""
prop_checkArrayAsString9 = verify checkArrayAsString "#!/bin/zsh\nlocal s=\"$@\""
prop_checkArrayAsStringZsh10 = verifyNot checkArrayAsString "#!/bin/zsh\nlocal a=\"$@[-2]\" b=$@[1]"
prop_checkArrayAsStringZsh12 = verifyNot checkArrayAsString "#!/bin/zsh\nlocal a=${@[(I)--silly]} b=${@[n]}"
prop_checkArrayAsStringZsh13 = verify checkArrayAsString "#!/bin/zsh\nlocal a=${@[n,m]}"
prop_checkArrayAsStringZsh11 = verify checkArrayAsString "#!/bin/zsh\nlocal a=\"$@[2,-1]\""
prop_checkArrayAsStringZshInteger1 = verifyNot checkArrayAsString "#!/bin/zsh\nf() { integer ret; ret=flag?1:2; local -i n; n=a*2; float x; x=y?1:0; }"
prop_checkArrayAsStringZshInteger2 = verify checkArrayAsString "#!/bin/zsh\nf() { integer ret; }\nret=flag?1:2"
checkArrayAsString params t@(T_Assignment id _ name _ word) =
    unless (isZshJoined params word || isZshElement params word) $
    if willConcatInAssignment word
    then
      warn (getId word) 2124
        "Assigning an array to a string! Assign as array, or use * instead of @ to concatenate."
    else
      when (willBecomeMultipleArgs word && not (isZshNumericAssignment params t name)) $
        warn (getId word) 2125
          "Brace expansions and globs are literal in assignments. Quote it or use an array."
checkArrayAsString _ _ = return ()

-- zsh: a numeric declaration must have executed before the assignment.
prop_checkArrayAsStringZshIntegerLater = verify checkArrayAsString "#!/bin/zsh\nf() { ret=flag?1:2; integer ret; }"
prop_checkArrayAsStringZshIntegerConditional = verify checkArrayAsString "#!/bin/zsh\nf() { if cond; then integer ret; fi; ret=flag?1:2; }"
prop_checkArrayAsStringZshIntegerUnset = verify checkArrayAsString "#!/bin/zsh\nf() { integer ret; if cond; then unset ret; fi; ret=flag?1:2; }"
prop_checkArrayAsStringZshIntegerCallee = verify checkArrayAsString "#!/bin/zsh\nclear() { unset ret; }\nf() { integer ret; clear; ret=flag?1:2; }"
prop_checkArrayAsStringZshIntegerFlags = verifyNot checkArrayAsString "#!/bin/zsh\nf() { integer -i 16 ret; ret=flag?1:2; float -E 4 val; val=a*b; }"
isZshNumericAssignment params t name =
    shellType params == Zsh && fromMaybe False (listToMaybe $ mapMaybe typeChange $ zshPriorCommands params t)
  where
    declares cmd = any (\(_, _, declared, _) -> declared == name) (getZshModifiedVariables cmd)
    isDeclaration command = command `elem` ["integer", "float", "typeset", "local", "declare", "private"]
    numeric command args =
        let flags = takeWhile (/= "--") args in
        not (any (numericFlag '+') flags)
        && (command `elem` ["integer", "float"] || any (numericFlag '-') flags)
    numericFlag sign (prefix:letters) = prefix == sign && any (`elem` "iFE") letters
    numericFlag _ _ = False
    typeChange cmd =
        case zshDirectSimpleCommand cmd >>= (\simple -> (,) simple <$> zshBuiltinWords simple) of
            Just (simple, (command, args)) | isDeclaration command && declares simple -> Just (numeric command args)
            _ | any mayChangeType (zshOwnTokens cmd) -> Just False
            _ -> Nothing
    mayChangeType cmd =
        case zshBuiltinWords cmd of
            Just ("unset", args) -> "-m" `elem` args
                || any (\arg -> null arg || takeWhile (/= '[') arg == name) args
            Just (command, _)
                | command `elem` ["eval", "source", "."] -> True
                | isDeclaration command -> declares cmd
                | null command || S.member command (definedNames params) -> True
            _ -> False

-- zsh: a recent initialization of a local scalar can make [@] a one-word
-- expansion. A write in another scope or a potential writer between the
-- initialization and use is not evidence of the parameter's current type.
isZshScalarExpansion params word =
    shellType params == Zsh && not (null arrays) && all scalar arrays
  where
    arrays = filter isArrayExpansion $ getWordParts word
    prior = dropWhile pureCondition $ zshPriorCommands params word
    scalar (T_DollarBraced _ _ l) =
        let text = concat $ oversimplify l
            (name, suffix) = span isVariableChar text
        in isVariableName name && "[@]" `isPrefixOf` suffix && scalarLocal name
    scalar _ = False
    scalarLocal name =
        case map zshDirectSimpleCommand (take 2 prior) of
            Just first : rest
                | local first && scalarWrite name first -> True
                | T_SimpleCommand _ [assignment] [] <- first
                , scalarAssignment name assignment
                , Just declaration : _ <- rest
                , local declaration -> any (\(_, _, declared, _) -> declared == name) $
                                       getZshModifiedVariables declaration
            _ -> False
    local cmd = case zshBuiltinWords cmd of
        Just ("local", args) -> not (any (=="-g") args)
        _ -> False
    scalarWrite name cmd = any (\(_, place, _, kind) -> case kind of
        DataString _ -> scalarAssignment name place
        _ -> False) (getZshModifiedVariables cmd)
    scalarAssignment name (T_Assignment _ Assign assigned [] value) =
        name == assigned && case value of T_Array {} -> False; _ -> True
    scalarAssignment _ _ = False
    pureCondition cmd = condition cmd && not (any writes (zshOwnTokens cmd))
    condition (T_Pipeline _ [] [cmd]) = condition cmd
    condition (T_Redirecting _ [] cmd) = condition cmd
    condition (T_Annotation _ _ cmd) = condition cmd
    condition (T_AndIf _ left right) = condition left && condition right
    condition (T_OrIf _ left right) = condition left && condition right
    condition (T_Condition _ DoubleBracket DoubleBracket _) = True
    condition _ = False
    writes = any (isTrueAssignmentSource . fourth) . getZshModifiedVariables
    fourth (_, _, _, x) = x

-- Earlier sibling commands, most recent first, without crossing into a
-- caller or assuming a loop body has only run once.
zshPriorCommands params t = concatMap earlier $ takeWhile (not . boundary . snd) pairs
  where
    path = NE.toList $ getPath (parentMap params) t
    pairs = zip path (drop 1 path)
    boundary node = isFunctionOrAnonymous node || case node of
        T_SourceCommand {} -> True
        T_ForIn {} -> True
        T_ForArithmetic {} -> True
        T_WhileExpression {} -> True
        T_UntilExpression {} -> True
        T_RepeatExpression {} -> True
        _ -> False
    earlier (child, T_AndIf _ left right) | same child right = [left]
    earlier (child, T_OrIf _ left right) | same child right = [left]
    earlier (child, parent@T_IfExpression {}) =
        case find (any (same child)) (getCommandSequences parent) of
            Just commands -> reverse (takeWhile (not . same child) commands)
                ++ [parent | not (firstCondition child parent)]
            Nothing -> []
    earlier (child, parent) =
        case find (any (same child)) (getCommandSequences parent) of
            Just commands -> reverse (takeWhile (not . same child) commands)
            Nothing -> []
    firstCondition child (T_IfExpression _ ((condition, _):_) _) = any (same child) condition
    firstCondition _ _ = False
    same left right = getId left == getId right

-- The scope summary answers whether an option may be on. Keep its old
-- suppression behavior unless it depends solely on a newly modeled wrapper
-- and we have no preceding command that enables the option.
zshCanSuppressOption params option active t =
    active && (shellType params /= Zsh || fromMaybe legacy (listToMaybe changes))
  where
    legacy = S.member option $ zshLegacyPositiveOptions params
    changes = mapMaybe optionState
        [change | cmd <- zshPriorCommands params t,
                  simple <- maybeToList (zshDirectSimpleCommand cmd),
                  change <- reverse (zshCommandOptionChanges simple)]
    optionState (ZshSetOption name) | option == name = Just True
    optionState (ZshUnsetOption name) | option == name = Just False
    optionState _ = Nothing

-- zsh: $@[-1] and ${argv[2]} are one element
isZshElement params word =
    shellType params == Zsh && not (null arrays) && all isElement arrays
  where
    arrays = filter isArrayExpansion $ getWordParts word
    isElement part =
        case part of
            T_DollarBraced _ _ l -> concat (oversimplify l) `matches` elementRegex
            _ -> False
    -- A number, the name of one, a subscript that searches, the last one, or a
    -- slice of one element
    elementRegex = mkRegex "^([@*](\\[(-?[0-9]+|[A-Za-z_][A-Za-z0-9_]*|\\([iIrR][A-Za-z]*\\)[^,]*)\\]|: *-1)|([@*]|[A-Za-z_][A-Za-z0-9_]*\\[[@*]\\]):[^:]+:1)$"

-- zsh: ${(j:,:)array} and ${(F)array} join the elements into one string
isZshJoined params word =
    shellType params == Zsh && not (null arrays) && all joined arrays
  where
    arrays = filter isArrayExpansion $ getWordParts word
    joined part =
        case part of
            T_DollarBraced _ True l -> concat (oversimplify l) `matches` joinFlag
            _ -> False
    joinFlag = mkRegex "^\\([^)]*[jF]"

prop_checkArrayWithoutIndex1 = verifyTree checkArrayWithoutIndex "foo=(a b); echo $foo"
prop_checkArrayWithoutIndex2 = verifyNotTree checkArrayWithoutIndex "foo='bar baz'; foo=($foo); echo ${foo[0]}"
prop_checkArrayWithoutIndex3 = verifyTree checkArrayWithoutIndex "coproc foo while true; do echo cow; done; echo $foo"
prop_checkArrayWithoutIndex4 = verifyTree checkArrayWithoutIndex "coproc tail -f log; echo $COPROC"
prop_checkArrayWithoutIndex5 = verifyTree checkArrayWithoutIndex "a[0]=foo; echo $a"
prop_checkArrayWithoutIndex6 = verifyTree checkArrayWithoutIndex "echo $PIPESTATUS"
prop_checkArrayWithoutIndex7 = verifyTree checkArrayWithoutIndex "a=(a b); a+=c"
prop_checkArrayWithoutIndex8 = verifyTree checkArrayWithoutIndex "declare -a foo; foo=bar;"
prop_checkArrayWithoutIndex9 = verifyTree checkArrayWithoutIndex "read -r -a arr <<< 'foo bar'; echo \"$arr\""
prop_checkArrayWithoutIndex10 = verifyTree checkArrayWithoutIndex "read -ra arr <<< 'foo bar'; echo \"$arr\""
prop_checkArrayWithoutIndex11 = verifyNotTree checkArrayWithoutIndex "read -rpfoobar r; r=42"
prop_checkArrayWithoutIndex12 = verifyNotTree checkArrayWithoutIndex "#!/bin/sh\nPIPESTATUS=foo"
prop_checkArrayWithoutIndex13 = verifyNotTree checkArrayWithoutIndex "#!/bin/zsh\nfoo=(a b); echo $foo; foo+=c"
prop_checkArrayWithoutIndex14 = verifyTree checkArrayWithoutIndex "#!/bin/zsh\nsetopt ksharrays\nfoo=(a b); echo $foo"
prop_checkArrayWithoutIndex15 = verifyNotTree checkArrayWithoutIndex "#!/bin/zsh\nfoo=(a b); foo=bar"
prop_checkArrayWithoutIndex16 = verifyTree checkArrayWithoutIndex "#!/bin/zsh\nsetopt ksh_arrays\nfoo=(a b); foo=bar"
prop_checkArrayWithoutIndex17 = verifyNotTree checkArrayWithoutIndex "#!/bin/zsh\nsetopt shwordsplit\nfoo=(a b); echo $foo; foo=bar"
checkArrayWithoutIndex params _ =
    doVariableFlowAnalysis readF writeF defaultSet (variableFlow params)
  where
    defaultSet = S.fromList $ if shellType params == Bash then arrayVariables else []
    -- In zsh, $array is the whole array unless ksharrays is on
    zshWholeArrays = shellType params == Zsh && not (hasZshKshArrays params)
    readF _ (T_DollarBraced id _ token) _ | not zshWholeArrays = do
        s <- get
        return . maybeToList $ do
            name <- getLiteralString token
            guard $ S.member name s
            return $ makeComment WarningC id 2128
                    "Expanding an array without an index only gives the first element."
    readF _ _ _ = return []

    writeF _ (T_Assignment id mode name [] _) _ (DataString _) = do
        isArray <- gets (S.member name)
        return $ if not isArray then [] else
            case mode of
                -- In zsh, this replaces the whole array, unlike in bash
                Assign | zshWholeArrays -> []
                Assign -> [makeComment WarningC id 2178 "Variable was used as an array but is now assigned a string."]
                -- In zsh, array+=item appends an item
                Append | zshWholeArrays -> []
                Append -> [makeComment WarningC id 2179 "Use array+=(\"item\") to append items to an array."]

    writeF _ t name (DataArray _) = do
        modify (S.insert name)
        return []
    writeF _ expr name _ = do
        if isIndexed expr
          then modify (S.insert name)
          else modify (S.delete name)
        return []

    isIndexed expr =
        case expr of
            T_Assignment _ _ _ (_:_) _ -> True
            _ -> False

prop_checkStderrRedirect = verify checkStderrRedirect "test 2>&1 > cow"
prop_checkStderrRedirect2 = verifyNot checkStderrRedirect "test > cow 2>&1"
prop_checkStderrRedirect3 = verifyNot checkStderrRedirect "test 2>&1 > file | grep stderr"
prop_checkStderrRedirect4 = verifyNot checkStderrRedirect "errors=$(test 2>&1 > file)"
prop_checkStderrRedirect5 = verifyNot checkStderrRedirect "read < <(test 2>&1 > file)"
prop_checkStderrRedirect6 = verify checkStderrRedirect "foo | bar 2>&1 > /dev/null"
prop_checkStderrRedirect7 = verifyNot checkStderrRedirect "{ cmd > file; } 2>&1"
checkStderrRedirect params redir@(T_Redirecting _ [
    T_FdRedirect id "2" (T_IoDuplicate _ (T_GREATAND _) "1"),
    T_FdRedirect _ _ (T_IoFile _ op _)
    ] _) = case op of
            T_Greater _ -> error
            T_DGREAT _ -> error
            _ -> return ()
  where
    usesOutput t =
        case t of
            (T_Pipeline _ _ list) -> length list > 1 && not (isParentOf (parentMap params) (last list) redir)
            T_ProcSub {} -> True
            T_DollarExpansion {} -> True
            T_Backticked {} -> True
            _ -> False
    isCaptured = any usesOutput $ getPath (parentMap params) redir

    error = unless isCaptured $
        warn id 2069 "To redirect stdout+stderr, 2>&1 must be last (or use '{ cmd > file; } 2>&1' to clarify)."

checkStderrRedirect _ _ = return ()

lt x = trace ("Tracing " ++ show x) x -- STRIP
ltt t = trace ("Tracing " ++ show t)  -- STRIP


prop_checkSingleQuotedVariables  = verify checkSingleQuotedVariables "echo '$foo'"
prop_checkSingleQuotedVariables2 = verify checkSingleQuotedVariables "echo 'lol$1.jpg'"
prop_checkSingleQuotedVariables3 = verifyNot checkSingleQuotedVariables "sed 's/foo$/bar/'"
prop_checkSingleQuotedVariables3a = verify checkSingleQuotedVariables "sed 's/${foo}/bar/'"
prop_checkSingleQuotedVariables3b = verify checkSingleQuotedVariables "sed 's/$(echo cow)/bar/'"
prop_checkSingleQuotedVariables3c = verify checkSingleQuotedVariables "sed 's/$((1+foo))/bar/'"
prop_checkSingleQuotedVariables4 = verifyNot checkSingleQuotedVariables "awk '{print $1}'"
prop_checkSingleQuotedVariables5 = verifyNot checkSingleQuotedVariables "trap 'echo $SECONDS' EXIT"
prop_checkSingleQuotedVariables6 = verifyNot checkSingleQuotedVariables "sed -n '$p'"
prop_checkSingleQuotedVariables6a = verify checkSingleQuotedVariables "sed -n '$pattern'"
prop_checkSingleQuotedVariables6b = verifyNot checkSingleQuotedVariables "sed -n -e '/foo/h; ${ g; }'"
prop_checkSingleQuotedVariables6c = verifyNot checkSingleQuotedVariables "sed -e '${a\\\nEOF' -e '}'"
prop_checkSingleQuotedVariables6d = verifyNot checkSingleQuotedVariables "sed -n -e '/0$/h; 42,${' -e G -e '}'"
prop_checkSingleQuotedVariables7 = verifyNot checkSingleQuotedVariables "PS1='$PWD \\$ '"
prop_checkSingleQuotedVariables8 = verify checkSingleQuotedVariables "find . -exec echo '$1' {} +"
prop_checkSingleQuotedVariables9 = verifyNot checkSingleQuotedVariables "find . -exec awk '{print $1}' {} \\;"
prop_checkSingleQuotedVariables10 = verify checkSingleQuotedVariables "echo '`pwd`'"
prop_checkSingleQuotedVariables11 = verifyNot checkSingleQuotedVariables "sed '${/lol/d}'"
prop_checkSingleQuotedVariables12 = verifyNot checkSingleQuotedVariables "eval 'echo $1'"
prop_checkSingleQuotedVariables13 = verifyNot checkSingleQuotedVariables "busybox awk '{print $1}'"
prop_checkSingleQuotedVariables14 = verifyNot checkSingleQuotedVariables "[ -v 'bar[$foo]' ]"
prop_checkSingleQuotedVariables15 = verifyNot checkSingleQuotedVariables "git filter-branch 'test $GIT_COMMIT'"
prop_checkSingleQuotedVariables16 = verify checkSingleQuotedVariables "git '$a'"
prop_checkSingleQuotedVariables17 = verifyNot checkSingleQuotedVariables "rename 's/(.)a/$1/g' *"
prop_checkSingleQuotedVariables18 = verifyNot checkSingleQuotedVariables "echo '``'"
prop_checkSingleQuotedVariables19 = verifyNot checkSingleQuotedVariables "echo '```'"
prop_checkSingleQuotedVariables20 = verifyNot checkSingleQuotedVariables "mumps -run %XCMD 'W $O(^GLOBAL(5))'"
prop_checkSingleQuotedVariables21 = verifyNot checkSingleQuotedVariables "mumps -run LOOP%XCMD --xec 'W $O(^GLOBAL(6))'"
prop_checkSingleQuotedVariables22 = verifyNot checkSingleQuotedVariables "jq '$__loc__'"
prop_checkSingleQuotedVariables23 = verifyNot checkSingleQuotedVariables "command jq '$__loc__'"
prop_checkSingleQuotedVariables24 = verifyNot checkSingleQuotedVariables "exec jq '$__loc__'"
prop_checkSingleQuotedVariables25 = verifyNot checkSingleQuotedVariables "exec -c -a foo jq '$__loc__'"
prop_checkSingleQuotedVariables26 = verifyNot checkSingleQuotedVariables "runc exec ctr sh -c 'echo $HOME'"
prop_checkSingleQuotedVariables27 = verifyNot checkSingleQuotedVariables "run -0 nsenter -t 1 -m /bin/bash -eu -o pipefail -c 'echo $HOME'"
prop_checkSingleQuotedVariables28 = verifyNot checkSingleQuotedVariables "kubectl exec pod -- sh -euc 'echo $HOME'"
prop_checkSingleQuotedVariables29 = verify checkSingleQuotedVariables "runc exec ctr sh -c 'echo $HOME' 'echo $HOME'"
prop_checkSingleQuotedVariables30 = verify checkSingleQuotedVariables "runc exec ctr sh -x 'echo $HOME'"
prop_checkSingleQuotedVariables31 = verify checkSingleQuotedVariables "runc exec ctr sh script -c 'echo $HOME'"
prop_checkSingleQuotedVariables32 = verify checkSingleQuotedVariables "echo sh --rcfile 'echo $HOME'"
prop_checkSingleQuotedVariables33 = verifyNot checkSingleQuotedVariables "chroot /mnt /bin/ksh93 -c 'echo $HOME'"
prop_checkSingleQuotedVariables34 = verifyNot checkSingleQuotedVariables "yq '.a as $x | $x'"
prop_checkSingleQuotedVariables35 = verifyNot checkSingleQuotedVariables "#!/bin/zsh\nPROMPT='%~ $(git_prompt_info) '\nRPROMPT='$x'"
prop_checkSingleQuotedVariables36 = verifyNot checkSingleQuotedVariables "#!/bin/zsh\nlocal user='%{$fg[magenta]%}%n'"
prop_checkSingleQuotedVariables37 = verifyNot checkSingleQuotedVariables "#!/bin/zsh\nzstyle -e ':completion:*' max-errors 'reply=($#PREFIX)'"
prop_checkSingleQuotedVariables38 = verify checkSingleQuotedVariables "#!/bin/zsh\necho '$x'"
prop_checkSingleQuotedVariables39 = verify checkSingleQuotedVariables "#!/bin/bash\nPROMPT='$x'"
prop_checkSingleQuotedVariables40 = verifyNot checkSingleQuotedVariables "#!/bin/zsh\nopts+=( '--method=[method]:method:($methods)' '-dev[use $ROOT/lib]' )"
prop_checkSingleQuotedVariables41 = verifyNot checkSingleQuotedVariables "#!/bin/zsh\n_arguments '1: :->cmds' '*: :($words)'"
prop_checkSingleQuotedVariables42 = verifyNot checkSingleQuotedVariables "#!/bin/zsh\n_regex_words commands 'command' 'add:add a file:$add_args' 'rm:remove a file'"
prop_checkSingleQuotedVariables43 = verifyNot checkSingleQuotedVariables "#!/bin/zsh\nmy_regex_args _x -'consume ${match[1]}' ':packages:package:_pkgs $x'"
prop_checkSingleQuotedVariables44 = verifyNot checkSingleQuotedVariables "#!/bin/zsh\ncmds=( 'dev:specify device:$dev_args' 'help:show `foo help`' )"
-- In zsh, single-quoted values of variables are taken as code for later
prop_checkSingleQuotedVariables45 = verifyNot checkSingleQuotedVariables "#!/bin/zsh\nmsgs=( 'error: $x' )"
prop_checkSingleQuotedVariables46 = verify checkSingleQuotedVariables "#!/bin/bash\nmy_regex_args -'consume ${match[1]}' ':packages:package:_pkgs $x'"
prop_checkSingleQuotedVariables47 = verify checkSingleQuotedVariables "#!/bin/zsh\n_message 'unknown subcommand: $subcmd'"
prop_checkSingleQuotedVariables48 = verifyNot checkSingleQuotedVariables "#!/bin/zsh\ncompctl -s '$(zftp session)' zfsession"
prop_checkSingleQuotedVariables49 = verify checkSingleQuotedVariables "#!/bin/zsh\nadd_args=x; echo 'add:add a file:$add_args'"
prop_checkSingleQuotedVariables50 = verifyNot checkSingleQuotedVariables "#!/bin/zsh\ntypeset -g POWERLEVEL9K_DIR_CONTENT_EXPANSION='${P9K_CONTENT//\\%/%%}'\nlocal cond='$commands[node]'\np+='$x'"
prop_checkSingleQuotedVariables51 = verifyNot checkSingleQuotedVariables "#!/bin/zsh\nsegment $0 red '${(M)x:#vicmd}' '${path[(r)/nix/*]}' '${${x}%y}' '${x::=y}'"
prop_checkSingleQuotedVariables52 = verify checkSingleQuotedVariables "#!/bin/zsh\nprint 'Hello $USER'"
prop_checkSingleQuotedVariables53 = verify checkSingleQuotedVariables "#!/bin/zsh\nx=$(print 'Hello $USER')"
prop_checkSingleQuotedVariables54 = verify checkSingleQuotedVariables "#!/bin/bash\nmsg='Hello $USER'"
prop_checkSingleQuotedVariables55 = verifyNot checkSingleQuotedVariables "#!/bin/zsh\nsegment $0 red '$x'"
prop_checkSingleQuotedVariables56 = verify checkSingleQuotedVariables "#!/bin/zsh\nexport PATH='$HOME/.local/bin:$PATH'"
prop_checkSingleQuotedVariables57 = verify checkSingleQuotedVariables "#!/bin/zsh\nfpath=('$ZDOTDIR/functions' $fpath)"
prop_checkSingleQuotedVariables58 = verify checkSingleQuotedVariables "#!/bin/zsh\nGIT_DIR='$HOME/x' git status"
prop_checkSingleQuotedVariables59 = verify checkSingleQuotedVariables "#!/bin/zsh\nread -q '?Overwrite $file? [(y)es/(n)o] '"
prop_checkSingleQuotedVariables60 = verify checkSingleQuotedVariables "#!/bin/zsh\nprint 'Users: ${(j:, :)names}'"
prop_checkSingleQuotedVariables61 = verifyNot checkSingleQuotedVariables "#!/bin/zsh\nlocal git_info='$(git_prompt_info)'\nPROMPT='%n ${git_info}'"
prop_checkSingleQuotedVariables62 = verifyNot checkSingleQuotedVariables "#!/bin/zsh\nprint -r -- 'typeset -ga x=(\"${(@e)y}\")' > file"
prop_checkSingleQuotedVariablesZshAssertion = verifyNot checkSingleQuotedVariables
    "#!/bin/zsh\nassertFalse 'explanation' '$(check \"$value\")'"
prop_checkSingleQuotedVariablesZshAssertionMessage = verify checkSingleQuotedVariables
    "#!/bin/zsh\nassertFalse 'wrong value: $value' false"
prop_checkSingleQuotedVariablesZshAssertionShadow = verify checkSingleQuotedVariables
    "#!/bin/zsh\nassertFalse() { print -r -- \"$@\"; }; assertFalse '$value'"
prop_checkSingleQuotedVariablesBashAssertion = verify checkSingleQuotedVariables
    "#!/bin/bash\nassertFalse 'explanation' '$(check \"$value\")'"
prop_checkSingleQuotedVariablesZshPromptCondition = verifyNot checkSingleQuotedVariables
    "#!/bin/zsh\ntypeset -g \"_p9k__segment_cond_${side}[index]\"='$enabled'"
prop_checkSingleQuotedVariablesZshOtherCondition = verify checkSingleQuotedVariables
    "#!/bin/zsh\ntypeset -g \"ordinary_${side}[index]\"='$enabled'"
prop_checkSingleQuotedVariablesZshPatternDelimiter = verifyNot checkSingleQuotedVariables
    "#!/bin/zsh\n[[ $word == '$('* ]]"
prop_checkSingleQuotedVariablesZshPatternExpansion = verify checkSingleQuotedVariables
    "#!/bin/zsh\n[[ $word == '$HOME' ]]"
prop_checkSingleQuotedVariablesZtrCode = verifyNot checkSingleQuotedVariables
    "#!/bin/zsh\nztr test '(( res )); [[ $value == yes ]]' 'description'"
prop_checkSingleQuotedVariablesZtrDescription = verify checkSingleQuotedVariables
    "#!/bin/zsh\nztr test 'true' 'description $value'"
prop_checkSingleQuotedVariablesZtrBash = verify checkSingleQuotedVariables
    "#!/bin/bash\nztr test '[[ $value == yes ]]' 'description'"
prop_checkSingleQuotedVariablesSedEscapedDollar = verifyNot checkSingleQuotedVariables
    "#!/bin/zsh\nsed -i '\\|source \"\\$ROOT/file\"|d' config"
prop_checkSingleQuotedVariablesSedUnescapedDollar = verify checkSingleQuotedVariables
    "#!/bin/zsh\nsed -i 's/\\$literal/$replacement/' config"


prop_checkSingleQuotedVariablesZshPath = verify checkSingleQuotedVariables
    "#!/bin/zsh\ncat '$HOME/config'"
prop_checkSingleQuotedVariablesZshPathTest = verify checkSingleQuotedVariables
    "#!/bin/zsh\n[[ -f '$HOME/config' ]]"
prop_checkSingleQuotedVariablesZshGenerated = verifyNot checkSingleQuotedVariables
    "#!/bin/zsh\nprint 'echo $HOME' > script"
prop_checkSingleQuotedVariablesZshDescriptor = verifyNot checkSingleQuotedVariables
    "#!/bin/zsh\nprint -u 3 -- 'echo $HOME'"
prop_checkSingleQuotedVariablesZshStderr = verify checkSingleQuotedVariables
    "#!/bin/zsh\nlocal value=bad\nprint >&2 'bad value: $value'"
prop_checkSingleQuotedVariablesZshNamedLiteral = verifyNot checkSingleQuotedVariables
    "#!/bin/zsh\nprint 'command not found in $PATH'"
prop_checkSingleQuotedVariablesZshPrintfFormat = verifyNot checkSingleQuotedVariables
    "#!/bin/zsh\nprint -f '%2$s' -- a b"
prop_checkSingleQuotedVariablesZshPatternFragment = verifyNot checkSingleQuotedVariables
    "#!/bin/zsh\n[[ $shell == '$0'* || $prompt != *'$(vcs)'* ]]"
prop_checkSingleQuotedVariablesZshBrctl = verify checkSingleQuotedVariables
    "#!/bin/zsh\nlocal subcmd=foo\n_message 'unknown subcommand: $subcmd'"
prop_checkSingleQuotedVariablesZshMessageUnset = verify checkSingleQuotedVariables
    "#!/bin/zsh\n_message 'unknown subcommand: $subcmd'"
prop_checkSingleQuotedVariablesZshMessageEnvironment = verifyNot checkSingleQuotedVariables
    "#!/bin/zsh\n_message 'uses $REVIEW_BASE env var or origin default branch'"
prop_checkSingleQuotedVariablesZshMessageCompletion = verify checkSingleQuotedVariables
    "#!/bin/zsh\n_message 'no match for $PREFIX'"
prop_checkSingleQuotedVariablesZshMessageImportedValue = verify checkSingleQuotedVariables
    "#!/bin/zsh\n_message 'cannot access $WORKTREE'"
prop_checkSingleQuotedVariablesZshWidget = verify checkSingleQuotedVariables
    "#!/bin/zsh\nlocal value=bad\nzle -M 'bad value: $value'"
prop_checkSingleQuotedVariablesZshMarkdown = verifyNot checkSingleQuotedVariables
    "#!/bin/zsh\necho 'FOO is deprecated. Use `BAR` or `foo --bar` instead.'"
prop_checkSingleQuotedVariablesZshBackticks = verify checkSingleQuotedVariables
    "#!/bin/zsh\necho 'Today is `date +%F`'"
prop_checkSingleQuotedVariablesZshTemplate = verifyNot checkSingleQuotedVariables
    "#!/bin/zsh\n[[ $exp == '${P9K_GAP}' ]]"
prop_checkSingleQuotedVariablesZshDynamicShell = verifyNot checkSingleQuotedVariables
    "#!/bin/zsh\n$shell -fc 'echo $HOME'"

checkSingleQuotedVariables params t@(T_SingleQuoted id s)
    | shellType params == Zsh =
        when (plain `matches` re && zshNeedsExpansion) showMessage
    | otherwise =
        when (s `matches` re) $
            if "sed" == commandName
            then unless (s `matches` sedContra) showMessage
            else unless isProbablyOk showMessage
  where
    parents = parentMap params
    path = NE.toList $ getPath parents t
    pathIds = map getId path
    command = getClosestCommand parents t
    showMessage = info id 2016
        "Expressions don't expand in single quotes, use double quotes for that."
    commandName = fromMaybe "" $ do
        cmd <- getClosestCommand parents t
        name <- getCommandBasename cmd
        return $ if name == "find" then getFindCommand cmd else if name == "git" then getGitCommand cmd else if name == "mumps" then getMumpsCommand cmd else name

    isProbablyOk =
            any isOkAssignment (NE.take 3 $ getPath parents t)
            || commandName `elem` [
                "trap"
                ,"sh"
                ,"bash"
                ,"ksh"
                ,"zsh"
                ,"ssh"
                ,"eval"
                ,"xprop"
                ,"alias"
                ,"sudo" -- covering "sudo sh" and such
                ,"doas" -- same as sudo
                ,"run0" -- same as sudo
                ,"docker" -- like above
                ,"podman"
                ,"oc"
                ,"dpkg-query"
                ,"jq"  -- could also check that user provides --arg
                ,"yq"
                ,"rename"
                ,"rg"
                ,"unset"
                ,"git filter-branch"
                ,"mumps -run %XCMD"
                ,"mumps -run LOOP%XCMD"
                ]
            || "awk" `isSuffixOf` commandName
            || "perl" `isPrefixOf` commandName
            || isShellScriptArgument

    zshNeedsExpansion
        | commandName == "sed" = not (s `matches` sedContra)
        | any isOkAssignment (take 3 path) || isPowerlevelCondition = False
        | otherwise = immediateDisplay || literalPath || immediateAssignment || exactComparison || assertionMessage

    -- Keep word boundaries when ignoring escaped text.
    plain = unescaped s
    unescaped ('\\':_:rest) = ' ' : unescaped rest
    unescaped (c:rest) = c : unescaped rest
    unescaped [] = []
    plainReference = mkRegex "^\\$([a-zA-Z_][a-zA-Z_0-9]*|[0-9]+|\\{[a-zA-Z_][a-zA-Z_0-9]*\\})$"
    argv = fromMaybe [] $ command >>= getCommandArgv
    args = drop 1 $ dropWhile isModifier argv
    isModifier word = getLiteralString word `elem` map Just (zshPrecommandModifiers ++ ["command"])
    containsQuote word = getId word `elem` pathIds
    soleQuote (T_NormalWord _ [T_SingleQuoted quoteId _]) = quoteId == id
    soleQuote _ = False

    immediateDisplay = '\n' `notElem` s && any soleQuote args && not generatedOutput
        && (case commandName of
            "read" -> '?' `elem` s
            "zle" -> case args of
                flag:message:_ -> getLiteralString flag == Just "-M" && soleQuote message && displayText
                _ -> False
            "_message" -> displayText || any (not . namesEnvironmentVariable) names
            name -> name `elem` ["echo", "print", "printf"] && displayText)

    -- Require wording that actually names an environment variable.
    namesEnvironmentVariable name = not (knownName name)
        && any isUpper name && not (any isLower name)
        && name `notElem` zshCompletionVariables
        && any (`isInfixOf` plain) ["$" ++ name ++ " env var", "environment variable $" ++ name]
    names = filter (not . literalNameMention) $ zshDeferredParameterNames plain
    displayText = not formatSyntax && (plain `matches` plainReference || any knownName names
        || plain `matches` mkRegex "`(date|pwd|whoami|hostname|uname|id|basename|dirname)( [^`]*)?`|\\$\\([^)]+\\)|\\$[0-9]|\\$\\{\\([^)]+\\)[a-zA-Z_]")
    knownName name = S.member name (wholeAssignments params)
        || name `elem` ["USER", "LOGNAME", "HOME", "PWD", "OLDPWD", "HOST"]
    formatSyntax = commandName `elem` ["printf", "print"]
        && plain `matches` mkRegex "%[0-9]+\\$[a-zA-Z]|\\$[a-zA-Z_0-9]*%"
    literalNameMention name =
        name `elem` ["PATH", "path", "FPATH", "fpath"] && plain /= ('$':name)
        || any (`isInfixOf` plain) ["$" ++ name ++ " is not defined", "$" ++ name ++ " is unset"]

    generatedOutput = any routesOutput path || commandName == "print" && storesOutput args
        || any (`isPrefixOf` dropWhile isSpace plain) ["if [[ ", "typeset ", "for ", "return "]
      where
        routesOutput (T_Redirecting _ redirs _) = any writesStdout redirs
        routesOutput (T_Pipeline _ _ cmds) = case dropWhile (not . containsQuote) cmds of
            _:_:_ -> True
            _ -> False
        routesOutput _ = False
        writesStdout (T_FdRedirect _ fd (T_IoFile _ op _)) = fd `elem` ["", "1", "&"] && case op of
            T_Greater {} -> True
            T_GREATAND {} -> True
            T_DGREAT {} -> True
            T_CLOBBER {} -> True
            _ -> False
        writesStdout (T_FdRedirect _ fd (T_IoDuplicate _ (T_GREATAND _) target)) =
            fd `elem` ["", "1", "&"] && target `notElem` ["1", "2"]
        writesStdout _ = False
        storesOutput (word:rest) = case getLiteralString word of
            Just "-u" -> case rest of
                fd:more -> getLiteralString fd `notElem` [Just "1", Just "2"] || storesOutput more
                _ -> False
            Just ('-':'u':fd@(_:_)) -> fd `notElem` ["1", "2"] || storesOutput rest
            Just ('-':flags@(first:_)) | first /= '-' ->
                any (`elem` "vsz") flags || storesOutput rest
            _ -> False
        storesOutput _ = False

    literalPath =
        commandName `elem` ["cd", "pushd", "cp", "mv", "rm", "mkdir", "rmdir", "cat", "source", ".", "chmod", "chown", "ln", "touch"]
            && any containsQuote args && not ("-" `isPrefixOf` s)
        || any fileTest path
    fileTest (TC_Unary _ _ op arg) = op `elem`
        ["-b", "-c", "-d", "-e", "-f", "-g", "-h", "-k", "-L", "-N", "-O", "-p", "-r", "-S", "-s", "-u", "-w", "-x"]
        && containsQuote arg
    fileTest (TC_Binary _ _ op lhs rhs) =
        op `elem` ["-nt", "-ot", "-ef"] && any containsQuote [lhs, rhs]
    fileTest _ = False

    immediateAssignment =
        any immediateValue (take 5 path) || commandName == "typeset" && "-g" `elem` mapMaybe getLiteralString args
            && any explicitAssignmentWord args
      where
        immediateValue (T_Assignment _ _ name _ _) = name `elem`
            ["PATH", "path", "FPATH", "fpath", "MANPATH", "manpath", "CDPATH", "cdpath", "MODULE_PATH", "module_path", "ZDOTDIR"]
            || commandName == "export" || any prefixEnvironment (take 6 path)
        immediateValue _ = False
        prefixEnvironment (T_SimpleCommand _ assignments (_:_)) =
            commandName `notElem` ["local", "typeset", "declare", "readonly", "integer", "float", "private"]
                && any containsQuote assignments
        prefixEnvironment _ = False
        explicitAssignmentWord word = containsQuote word && '=' `elem` getLiteralStringDef "" word

    -- A single parameter with no glob or regex syntax suggests a comparison
    -- of values. Quoted expansion fragments in a pattern are literal data.
    exactComparison = plain `matches` plainReference && any knownName names && any matching path
      where
        matching (TC_Binary _ DoubleBracket op lhs rhs) =
            op `elem` ["=", "=="] && soleQuote rhs && any isExpansion (getWordParts lhs)
        matching _ = False
        isExpansion T_DollarBraced {} = True
        isExpansion (T_DoubleQuoted _ parts) = any isExpansion parts
        isExpansion _ = False

    assertionMessage
        | commandName `elem` ["assertTrue", "assertFalse"] && any soleQuote args =
            case args of
                message:_:_ -> soleQuote message
                [_] -> S.member commandName $ definedNames params
                _ -> False
        | commandName == "ztr", subcommand:_:message:_ <- args =
            getLiteralString subcommand == Just "test" && soleQuote message
        | otherwise = False

    -- Powerlevel10k stores deferred segment conditions in dynamically named
    -- arrays. A word such as "_p9k__segment_cond_${side}[i]"='$x' need not
    -- parse as an ordinary assignment, so look at its literal word parts.
    isPowerlevelCondition = fromMaybe False $ do
        cmd : args <- getClosestCommand parents t >>= getCommandArgv
        guard $ getLiteralString cmd == Just "typeset"
        let (flags, operands) = span isFlag args
        guard $ any ((== Just "-g") . getLiteralString) flags
        word <- find (\w -> getId w `elem` pathIds) operands
        T_SingleQuoted quoteId _ : reversedLhs <- return $ reverse $ getWordParts word
        let lhs = getLiteralStringDef "\0" $ T_NormalWord (getId word) (reverse reversedLhs)
        return $ quoteId == id && "_p9k__segment_cond_" `isPrefixOf` lhs
            && '[' `elem` lhs && "]=" `isSuffixOf` lhs

    -- Like `runc exec ctr sh -c 'echo $HOME'`
    isShellScriptArgument = fromMaybe False $ do
        T_Redirecting _ _ (T_SimpleCommand _ _ words) <- getClosestCommand parents t
        let pathIds = map getId $ NE.toList $ getPath parents t
        let before = takeWhile (\w -> getId w `notElem` pathIds) words
        return $ any isShellInvocation $ tails $ map (fromMaybe "" . getLiteralString) before
    isShellInvocation (cmd:opts) =
        basename cmd `elem` ["sh", "bash", "dash", "ash", "ksh", "ksh88", "ksh93", "mksh", "oksh", "zsh"] && endsWithDashC opts
    isShellInvocation _ = False
    endsWithDashC opts =
        case opts of
            [flag] -> flag `matches` mkRegex "^-[a-zA-Z]*c[a-zA-Z]*$"
            flag:_:rest | flag `elem` ["-o", "+o", "-O", "+O"] -> endsWithDashC rest
            flag:rest | take 1 flag `elem` ["-", "+"] -> endsWithDashC rest
            _ -> False

    commonlyQuoted = ["PS1", "PS2", "PS3", "PS4", "PROMPT_COMMAND"] ++ zshPrompts
    zshPrompts =
        if shellType params == Zsh
        then ["PROMPT", "PROMPT2", "PROMPT3", "PROMPT4", "RPROMPT", "RPROMPT2", "RPS1", "RPS2", "SPROMPT"]
        else []
    isOkAssignment t =
        case t of
            T_Assignment _ _ name _ _ -> name `elem` commonlyQuoted
            TC_Unary _ _ "-v" _ -> True
            _ -> False

    re = mkRegex "\\$[{(0-9a-zA-Z_]|`[^`]+`"
    sedContra = mkRegex "\\$[acdgGilpPsxy]($|[^a-zA-Z])|\\$\\{[[:space:]]*($|/|[acdgGilpPsxy]($|[^a-zA-Z]))"

    getFindCommand (T_SimpleCommand _ _ words) =
        let list = map getLiteralString words
            cmd  = dropWhile (\x -> x `notElem` map Just ["-exec", "-execdir", "-ok", "-okdir"]) list
        in
          case cmd of
            (flag:cmd:rest) -> fromMaybe "find" cmd
            _ -> "find"
    getFindCommand (T_Redirecting _ _ cmd) = getFindCommand cmd
    getFindCommand _ = "find"
    getGitCommand (T_SimpleCommand _ _ words) =
        case map getLiteralString words of
            Just "git":Just "filter-branch":_ -> "git filter-branch"
            _ -> "git"
    getGitCommand (T_Redirecting _ _ cmd) = getGitCommand cmd
    getGitCommand _ = "git"
    getMumpsCommand (T_SimpleCommand _ _ words) =
        case map getLiteralString words of
            Just "mumps":Just "-run":Just "%XCMD":_ -> "mumps -run %XCMD"
            Just "mumps":Just "-run":Just "LOOP%XCMD":_ -> "mumps -run LOOP%XCMD"
            _ -> "mumps"
    getMumpsCommand (T_Redirecting _ _ cmd) = getMumpsCommand cmd
    getMumpsCommand _ = "mumps"
checkSingleQuotedVariables _ _ = return ()


prop_checkUnquotedN = verify checkUnquotedN "if [ -n $foo ]; then echo cow; fi"
prop_checkUnquotedN2 = verify checkUnquotedN "[ -n $cow ]"
prop_checkUnquotedN3 = verifyNot checkUnquotedN "[[ -n $foo ]] && echo cow"
prop_checkUnquotedN4 = verify checkUnquotedN "[ -n $cow -o -t 1 ]"
prop_checkUnquotedN5 = verifyNot checkUnquotedN "[ -n \"$@\" ]"
checkUnquotedN _ (TC_Unary _ SingleBracket "-n" t) | willSplit t =
    unless (any isArrayExpansion $ getWordParts t) $ -- There's SC2198 for these
       err (getId t) 2070 "-n doesn't work with unquoted arguments. Quote or use [[ ]]."
checkUnquotedN _ _ = return ()

prop_checkNumberComparisons1 = verify checkNumberComparisons "[[ $foo < 3 ]]"
prop_checkNumberComparisons2 = verify checkNumberComparisons "[[ 0 >= $(cmd) ]]"
prop_checkNumberComparisons3 = verifyNot checkNumberComparisons "[[ $foo ]] > 3"
prop_checkNumberComparisons4 = verify checkNumberComparisons "[[ $foo > 2.72 ]]"
prop_checkNumberComparisons5 = verify checkNumberComparisons "[[ $foo -le 2.72 ]]"
prop_checkNumberComparisons6 = verify checkNumberComparisons "[[ 3.14 -eq $foo ]]"
prop_checkNumberComparisons7 = verifyNot checkNumberComparisons "[[ 3.14 == $foo ]]"
prop_checkNumberComparisons8 = verify checkNumberComparisons "[ foo <= bar ]"
prop_checkNumberComparisons9 = verify checkNumberComparisons "[ foo \\>= bar ]"
prop_checkNumberComparisons11 = verify checkNumberComparisons "[ $foo -eq 'N' ]"
prop_checkNumberComparisons12 = verify checkNumberComparisons "[ x$foo -gt x${N} ]"
prop_checkNumberComparisons13 = verify checkNumberComparisons "[ $foo > $bar ]"
prop_checkNumberComparisons14 = verifyNot checkNumberComparisons "[[ foo < bar ]]"
prop_checkNumberComparisons15 = verifyNot checkNumberComparisons "[ $foo '>' $bar ]"
prop_checkNumberComparisons16 = verify checkNumberComparisons "[ foo -eq 'y' ]"
prop_checkNumberComparisons17 = verify checkNumberComparisons "[[ 'foo' -eq 2 ]]"
prop_checkNumberComparisons18 = verify checkNumberComparisons "[[ foo -eq 2 ]]"
prop_checkNumberComparisons19 = verifyNot checkNumberComparisons "foo=1; [[ foo -eq 2 ]]"
prop_checkNumberComparisons20 = verify checkNumberComparisons "[[ 2 -eq / ]]"
prop_checkNumberComparisons21 = verify checkNumberComparisons "[[ foo -eq foo ]]"
prop_checkNumberComparisons22 = verify checkNumberComparisons "x=10; [[ $x > $z ]]"
prop_checkNumberComparisons23 = verify checkNumberComparisons "x=0; if [[ -n $def ]]; then x=$def; fi; while [ $x > $z ]; do lol; done"
prop_checkNumberComparisons24 = verify checkNumberComparisons "x=$RANDOM; [ $x > $z ]"
prop_checkNumberComparisons25 = verify checkNumberComparisons "[[ $((n++)) > $x ]]"
prop_checkNumberComparisons26 = verifyNot checkNumberComparisons "#!/bin/zsh\n[[ 1.5 -lt 2 ]]"
prop_checkNumberComparisons27 = verify checkNumberComparisons "#!/bin/zsh\n[ 1.5 -lt 2 ]"
prop_checkNumberComparisons28 = verifyNot checkNumberComparisons "#!/bin/zsh\n[[ CURRENT -ge 2 && compstate[nmatches] -gt 1 && '#key' -eq 3 ]]"
prop_checkNumberComparisons29 = verify checkNumberComparisons "#!/bin/bash\n[[ CURRENT -ge 2 ]]"
prop_checkNumberComparisons30 = verify checkNumberComparisons "#!/bin/zsh\n[[ CURENT -ge 2 ]]"
prop_checkNumberComparisonsZsh32 = verifyNot checkNumberComparisons "#!/bin/zsh\n[[ $x -ne NM+1 && _frozen[$x] -eq 0 && KITTY[(wIe)a-b] -eq 0 ]]"
prop_checkNumberComparisonsZsh33 = verify checkNumberComparisons "#!/bin/zsh\n[[ $x -eq foo-bar ]]"
prop_checkNumberComparisons31 = verify checkNumberComparisons "#!/bin/zsh\n[[ foo[1] -gt 1 ]]"

checkNumberComparisons params (TC_Binary id typ op lhs rhs) = do
    if isNum lhs || isNum rhs
      then do
        when (isLtGt op) $
          err id 2071 $
            op ++ " is for string comparisons. Use " ++ eqv op ++ " instead."
        when (isLeGe op && hasStringComparison) $
            err id 2071 $ op ++ " is not a valid operator. " ++
              "Use " ++ eqv op ++ " ."
      else do
        when (isLeGe op || isLtGt op) $
            mapM_ checkDecimals [lhs, rhs]

        when (isLeGe op && hasStringComparison) $
            err id 2122 $ op ++ " is not a valid operator. " ++
                "Use '! a " ++ esc ++ invert op ++ " b' instead."

        when (typ == SingleBracket && op `elem` ["<", ">"]) $
            case shellType params of
                Sh -> return ()  -- These are unsupported and will be caught by bashism checks.
                Dash -> err id 2073 $ "Escape \\" ++ op ++ " to prevent it redirecting."
                BusyboxSh -> err id 2073 $ "Escape \\" ++ op ++ " to prevent it redirecting."
                _ -> err id 2073 $ "Escape \\" ++ op ++ " to prevent it redirecting (or switch to [[ .. ]])."

    when (op `elem` arithmeticBinaryTestOps) $ do
        mapM_ checkDecimals [lhs, rhs]
        mapM_ checkString [lhs, rhs]


  where
      hasStringComparison = shellType params /= Sh
      isLtGt = flip elem ["<", "\\<", ">", "\\>"]
      isLeGe = flip elem ["<=", "\\<=", ">=", "\\>="]

      -- zsh compares decimals in [[ ]], but not in [ ]
      zshDecimals = shellType params == Zsh && typ == DoubleBracket
      checkDecimals hs =
        when (isFraction hs && not (hasFloatingPoint params) && not zshDecimals) $
            err (getId hs) 2072 decimalError
      decimalError = "Decimals are not supported. " ++
        "Either use integers only, or use bc or awk to compare."

      checkString t =
        let
            asString = getLiteralStringDef "\0" t
            isVar = isVariableName asString
            kind = if isVar then "a variable" else "an arithmetic expression"
            fix = if isVar then "$var" else "$((expr))"
        in
            when (isNonNum t) $
                if typ == SingleBracket
                then
                    err (getId t) 2170 $
                        "Invalid number for " ++ op ++ ". Use " ++ seqv op ++
                        " to compare as string (or use " ++ fix ++
                        " to expand as " ++ kind ++ ")."
                else
                    -- We should warn if any of the following holds:
                    --   The string is not a variable name
                    --   Any part of it is quoted
                    --   It's not a recognized variable name
                    when ((not isVar || any isQuotes (getWordParts t) || asString `notElem` assignedVariables)
                            && not (isZshArithmetic t)) $
                        warn (getId t) 2309 $
                            op ++ " treats this as " ++ kind ++ ". " ++
                            "Use " ++ seqv op ++ " to compare as string (or expand explicitly with " ++ fix ++ ")."

      -- Arithmetic that zsh code writes on purpose, as in completion functions:
      -- zsh's own variables like CURRENT, subscripts like compstate[nmatches],
      -- and '#key' for the character code of $key
      isZshArithmetic t = shellType params == Zsh && fromMaybe False (do
          str <- getLiteralStringExt globText t
          return $ case break (== '[') str of
              ('#':_, _) -> True
              (name, "") -> name `elem` zshKnownVariables || isExpression str
              (name, '[':rest) ->
                  "]" `isSuffixOf` rest && (name `elem` zshKnownVariables || name `elem` assignedVariables
                          || isVariableName name && ("_" `isPrefixOf` name || take 1 rest `elem` ["(", "\0"]))
                      || isExpression str
              _ -> False)
      globText (T_Glob _ s) = return s
      globText _ = return "\0"
      zshKnownVariables = shellInternalVariables params
      -- Sums like NM+1, with a number or only variables that are known
      isExpression str = any (`elem` "+-*/%") str && all isOperand operands && not (null operands)
          && (any (all isDigit) operands || all isKnown operands)
        where
          operands = filter (not . null) . splitOperands $ dropSubscripts str
          isOperand x = all isDigit x || isVariableName x
          isKnown x = x `elem` zshKnownVariables || x `elem` assignedVariables
      splitOperands s = case break (`elem` "+-*/%() ") s of
          (x, _:rest) -> x : splitOperands rest
          (x, []) -> [x]
      dropSubscripts s = case break (== '[') s of
          (x, '[':rest) -> x ++ dropSubscripts (drop 1 $ dropWhile (/= ']') rest)
          (x, _) -> x

      assignedVariables :: [String]
      assignedVariables = mapMaybe f (variableFlow params)
        where
            f t = do
                Assignment (_, _, name, _) <- return t
                return name

      isNonNum t = not . all numChar $ onlyLiteralString t
      numChar x = isDigit x || x `elem` "+-. "

      isNum t =
        case getWordParts t of
            [T_DollarArithmetic {}] -> True
            [b@(T_DollarBraced id _ c)] ->
                let
                    str = concat $ oversimplify c
                    var = getBracedReference str
                in fromMaybe False $ do
                    cfga <- cfgAnalysis params
                    state <- CF.getIncomingState cfga id
                    value <- CF.variableInScope state var
                    return $ CF.numericalStatus (CF.variableValue value) >= CF.NumericalStatusMaybe
            _ ->
                case oversimplify t of
                    [v] -> all isDigit v
                    _ -> False

      isFraction t =
        case oversimplify t of
            [v] -> isJust $ matchRegex floatRegex v
            _ -> False

      eqv ('\\':s) = eqv s
      eqv "<" = "-lt"
      eqv ">" = "-gt"
      eqv "<=" = "-le"
      eqv ">=" = "-ge"
      eqv _ = "the numerical equivalent"

      esc = if typ == SingleBracket then "\\" else ""
      seqv "-ge" = "! a " ++ esc ++ "< b"
      seqv "-gt" = esc ++ ">"
      seqv "-le" = "! a " ++ esc ++ "> b"
      seqv "-lt" = esc ++ "<"
      seqv "-eq" = "="
      seqv "-ne" = "!="
      seqv _ = "the string equivalent"

      invert ('\\':s) = invert s
      invert "<=" = ">"
      invert ">=" = "<"

      floatRegex = mkRegex "^[-+]?[0-9]+\\.[0-9]+$"
checkNumberComparisons _ _ = return ()

prop_checkSingleBracketOperators1 = verify checkSingleBracketOperators "[ test =~ foo ]"
checkSingleBracketOperators params (TC_Binary id SingleBracket "=~" lhs rhs)
    | shellType params `elem` [Bash, Ksh] =
        err id 2074 $ "Can't use =~ in [ ]. Use [[..]] instead."
checkSingleBracketOperators _ _ = return ()

prop_checkDoubleBracketOperators1 = verify checkDoubleBracketOperators "[[ 3 \\< 4 ]]"
prop_checkDoubleBracketOperators3 = verifyNot checkDoubleBracketOperators "[[ foo < bar ]]"
checkDoubleBracketOperators _ x@(TC_Binary id typ op lhs rhs)
    | typ == DoubleBracket && op `elem` ["\\<", "\\>"] =
        err id 2075 $ "Escaping " ++ op ++" is required in [..], but invalid in [[..]]"
checkDoubleBracketOperators _ _ = return ()

prop_checkConditionalAndOrs1 = verify checkConditionalAndOrs "[ foo && bar ]"
prop_checkConditionalAndOrs2 = verify checkConditionalAndOrs "[[ foo -o bar ]]"
prop_checkConditionalAndOrs3 = verifyNot checkConditionalAndOrs "[[ foo || bar ]]"
prop_checkConditionalAndOrs4 = verify checkConditionalAndOrs "[ foo -a bar ]"
prop_checkConditionalAndOrs5 = verify checkConditionalAndOrs "[ -z 3 -o a = b ]"
checkConditionalAndOrs _ t =
    case t of
        (TC_And id SingleBracket "&&" _ _) ->
            err id 2107 "Instead of [ a && b ], use [ a ] && [ b ]."
        (TC_And id DoubleBracket "-a" _ _) ->
            err id 2108 "In [[..]], use && instead of -a."
        (TC_Or id SingleBracket "||" _ _) ->
            err id 2109 "Instead of [ a || b ], use [ a ] || [ b ]."
        (TC_Or id DoubleBracket "-o" _ _) ->
            err id 2110 "In [[..]], use || instead of -o."

        (TC_And id SingleBracket "-a" _ _) ->
            warn id 2166 "Prefer [ p ] && [ q ] as [ p -a q ] is not well defined."
        (TC_Or id SingleBracket "-o" _ _) ->
            warn id 2166 "Prefer [ p ] || [ q ] as [ p -o q ] is not well defined."

        _ -> return ()

prop_checkQuotedCondRegex1 = verify checkQuotedCondRegex "[[ $foo =~ \"bar.*\" ]]"
prop_checkQuotedCondRegex2 = verify checkQuotedCondRegex "[[ $foo =~ '(cow|bar)' ]]"
prop_checkQuotedCondRegex3 = verifyNot checkQuotedCondRegex "[[ $foo =~ $foo ]]"
prop_checkQuotedCondRegex4 = verifyNot checkQuotedCondRegex "[[ $foo =~ \"bar\" ]]"
prop_checkQuotedCondRegex5 = verifyNot checkQuotedCondRegex "[[ $foo =~ 'cow bar' ]]"
prop_checkQuotedCondRegex6 = verify checkQuotedCondRegex "[[ $foo =~ 'cow|bar' ]]"
prop_checkQuotedCondRegex7 = verifyNot checkQuotedCondRegex "#!/bin/zsh\n[[ $foo =~ \"bar.*\" ]]"
-- zsh treats a quoted right-hand side as a regex too
checkQuotedCondRegex params _ | shellType params == Zsh = return ()
checkQuotedCondRegex _ (TC_Binary _ _ "=~" _ rhs) =
    case rhs of
        T_NormalWord id [T_DoubleQuoted _ _] -> error rhs
        T_NormalWord id [T_SingleQuoted _ _] -> error rhs
        _ -> return ()
  where
    error t =
        unless (isConstantNonRe t) $
            warn (getId t) 2076
                "Remove quotes from right-hand side of =~ to match as a regex rather than literally."
    re = mkRegex "[][*.+()|]"
    hasMetachars s = s `matches` re
    isConstantNonRe t = fromMaybe False $ do
        s <- getLiteralString t
        return . not $ hasMetachars s
checkQuotedCondRegex _ _ = return ()

prop_checkGlobbedRegex1 = verify checkGlobbedRegex "[[ $foo =~ *foo* ]]"
prop_checkGlobbedRegex2 = verify checkGlobbedRegex "[[ $foo =~ f* ]]"
prop_checkGlobbedRegex3 = verifyNot checkGlobbedRegex "[[ $foo =~ $foo ]]"
prop_checkGlobbedRegex4 = verifyNot checkGlobbedRegex "[[ $foo =~ ^c.* ]]"
prop_checkGlobbedRegex5 = verifyNot checkGlobbedRegex "[[ $foo =~ \\* ]]"
prop_checkGlobbedRegex6 = verifyNot checkGlobbedRegex "[[ $foo =~ (o*) ]]"
prop_checkGlobbedRegex7 = verifyNot checkGlobbedRegex "[[ $foo =~ \\*foo ]]"
prop_checkGlobbedRegex8 = verifyNot checkGlobbedRegex "[[ $foo =~ x\\* ]]"
checkGlobbedRegex _ (TC_Binary _ DoubleBracket "=~" _ rhs)
    | isConfusedGlobRegex s =
        warn (getId rhs) 2049 "=~ is for regex, but this looks like a glob. Use = instead."
    where s = concat $ oversimplify rhs
checkGlobbedRegex _ _ = return ()


prop_checkConstantIfs1 = verify checkConstantIfs "[[ foo != bar ]]"
prop_checkConstantIfs2a = verify checkConstantIfs "[ n -le 4 ]"
prop_checkConstantIfs2b = verifyNot checkConstantIfs "[[ n -le 4 ]]"
prop_checkConstantIfs3 = verify checkConstantIfs "[[ $n -le 4 && n != 2 ]]"
prop_checkConstantIfs4 = verifyNot checkConstantIfs "[[ $n -le 3 ]]"
prop_checkConstantIfs5 = verifyNot checkConstantIfs "[[ $n -le $n ]]"
prop_checkConstantIfs6 = verifyNot checkConstantIfs "[[ a -ot b ]]"
prop_checkConstantIfs7 = verifyNot checkConstantIfs "[ a -nt b ]"
prop_checkConstantIfs8 = verifyNot checkConstantIfs "[[ ~foo == '~foo' ]]"
prop_checkConstantIfs9 = verify checkConstantIfs "[[ *.png == [a-z] ]]"
prop_checkConstantIfs10 = verifyNot checkConstantIfs "[[ ~me == ~+ ]]"
prop_checkConstantIfs11 = verifyNot checkConstantIfs "[[ ~ == ~+ ]]"
prop_checkConstantIfs12 = verify checkConstantIfs "[[ '~' == x ]]"
checkConstantIfs _ (TC_Binary id typ op lhs rhs) | not isDynamic =
    if isConstant lhs && isConstant rhs
        then  warn id 2050 "This expression is constant. Did you forget the $ on a variable?"
        else checkUnmatchable id op lhs rhs
  where
    isDynamic =
        op `elem` arithmeticBinaryTestOps
            && typ == DoubleBracket
        || op `elem` [ "-nt", "-ot", "-ef"]

    checkUnmatchable id op lhs rhs =
        when (op `elem` ["=", "==", "!="] && not (wordsCanBeEqual lhs rhs)) $
            warn id 2193 "The arguments to this comparison can never be equal. Make sure your syntax is correct."
checkConstantIfs _ _ = return ()

prop_checkLiteralBreakingTest = verify checkLiteralBreakingTest "[[ a==$foo ]]"
prop_checkLiteralBreakingTest2 = verify checkLiteralBreakingTest "[ $foo=3 ]"
prop_checkLiteralBreakingTest3 = verify checkLiteralBreakingTest "[ $foo!=3 ]"
prop_checkLiteralBreakingTest4 = verify checkLiteralBreakingTest "[ \"$(ls) \" ]"
prop_checkLiteralBreakingTest5 = verify checkLiteralBreakingTest "[ -n \"$(true) \" ]"
prop_checkLiteralBreakingTest6 = verify checkLiteralBreakingTest "[ -z $(true)z ]"
prop_checkLiteralBreakingTest7 = verifyNot checkLiteralBreakingTest "[ -z $(true) ]"
prop_checkLiteralBreakingTest8 = verifyNot checkLiteralBreakingTest "[ $(true)$(true) ]"
prop_checkLiteralBreakingTest10 = verify checkLiteralBreakingTest "[ -z foo ]"
prop_checkLiteralBreakingTest11 = verifyNot checkLiteralBreakingTest "#!/bin/zsh\nf() { setopt localoptions extendedglob; [[ -n *.gleam(#qN^/) ]]; }"
prop_checkLiteralBreakingTest12 = verify checkLiteralBreakingTest "#!/bin/zsh\n[[ -n word ]]"
prop_checkLiteralBreakingTest13 = verify checkLiteralBreakingTest "#!/bin/zsh\n[[ -n *.log(#qN) ]]"
prop_checkLiteralBreakingTest15 = verifyNot checkLiteralBreakingTest "#!/bin/zsh\nsetopt extendedglob\n[[ -n $x || *.kts(#qN^/) ]]"
prop_checkLiteralBreakingTestZshQualifierInside = verify checkLiteralBreakingTest "#!/bin/zsh\nsetopt extendedglob\n[[ -n *(#qN).log ]]"
prop_checkLiteralBreakingTest14 = verifyNot checkLiteralBreakingTest "# shellcheck shell=zsh\n[[ -n *.gleam(#qN^/) ]]"
checkLiteralBreakingTest params t = sequence_ $
        case t of
            (TC_Nullary _ _ w@(T_NormalWord _ l)) -> do
                guard . not $ isConstant w -- Covered by SC2078
                guard . not $ isZshGlobQualified params w
                comparisonWarning l `mplus` tautologyWarning w "Argument to implicit -n is always true due to literal strings."
            (TC_Unary _ _ op w@(T_NormalWord _ l)) | not (isZshGlobQualified params w) ->
                case op of
                    "-n" -> tautologyWarning w "Argument to -n is always true due to literal strings."
                    "-z" -> tautologyWarning w "Argument to -z is always false due to literal strings."
                    _ -> fail "not relevant"
            _ -> fail "not my problem"
  where
    hasEquals = matchToken ('=' `elem`)
    isNonEmpty = matchToken (not . null)
    matchToken m t = maybe False m (getLiteralString t)

    comparisonWarning list = do
        token <- find hasEquals list
        return $ err (getId token) 2077 "You need spaces around the comparison operator."
    tautologyWarning t s = do
        token <- find isNonEmpty $ getWordParts t
        return $ err (getId token) 2157 s

-- zsh: a (#q...) glob qualifier, as in *.txt(#qN), makes [[ ]] expand the
-- word as a glob, and N makes it expand to nothing when nothing matches. It
-- needs EXTENDED_GLOB, which a script run on its own has to set itself.
isZshGlobQualified params token =
    shellType params == Zsh && hasZshExtendedGlob params && maybe False isZshQualifier (lastMaybe $ getWordParts token)
  where lastMaybe = listToMaybe . reverse

-- The parser reads *(#qN) like a ksh extglob, so any prefix is accepted
isZshQualifier part =
    case part of
        T_Extglob _ _ (first:_) -> "#q" `isPrefixOf` concat (oversimplify first)
        _ -> False

-- A word that expands to at most one file: a qualifier that keeps one match,
-- like (#qN[1]) or (#qNY1), or a plain path with a qualifier, like
-- $file(#qNm-30). A file test such as -f on a word with several matches
-- would see them all joined into one word.
isZshSingleMatch token = any single parts || not (any isPattern parts)
  where
    parts = getWordParts token
    single part =
        case part of
            T_Extglob _ _ [word] | isZshQualifier part ->
                concat (oversimplify word) `matches` oneMatch
            _ -> False
    -- These simple qualifiers have no operand that can contain Y1 or [1].
    -- An e:...: program or a named qualifier can contain that text as data.
    oneMatch = mkRegex "^#q[[:space:]N./@,]*(\\[-?1\\]|Y1)[[:space:]N./@,]*$"
    isPattern part =
        case part of
            T_Glob {} -> True
            T_Extglob _ prefix _ -> not (null prefix) || not (isZshQualifier part)
            _ -> False

prop_checkConstantNullary = verify checkConstantNullary "[[ '$(foo)' ]]"
prop_checkConstantNullary2 = verify checkConstantNullary "[ \"-f lol\" ]"
prop_checkConstantNullary3 = verify checkConstantNullary "[[ cmd ]]"
prop_checkConstantNullary4 = verify checkConstantNullary "[[ ! cmd ]]"
prop_checkConstantNullary5 = verify checkConstantNullary "[[ true ]]"
prop_checkConstantNullary6 = verify checkConstantNullary "[ 1 ]"
prop_checkConstantNullary7 = verify checkConstantNullary "[ false ]"
checkConstantNullary _ (TC_Nullary _ _ t) | isConstant t =
    case onlyLiteralString t of
        "false" -> err (getId t) 2158 "[ false ] is true. Remove the brackets."
        "0" -> err (getId t) 2159 "[ 0 ] is true. Use 'false' instead."
        "true" -> style (getId t) 2160 "Instead of '[ true ]', just use 'true'."
        "1" -> style (getId t) 2161 "Instead of '[ 1 ]', use 'true'."
        _ -> err (getId t) 2078 "This expression is constant. Did you forget a $ somewhere?"
  where
    string = onlyLiteralString t

checkConstantNullary _ _ = return ()

prop_checkForDecimals1 = verify checkForDecimals "((3.14*c))"
prop_checkForDecimals2 = verify checkForDecimals "foo[1.2]=bar"
prop_checkForDecimals3 = verifyNot checkForDecimals "declare -A foo; foo[1.2]=bar"
checkForDecimals params t@(TA_Expansion id _) = sequence_ $ do
    guard $ not (hasFloatingPoint params)
    first:rest <- getLiteralString t
    guard $ isDigit first && '.' `elem` rest
    return $ err id 2079 "(( )) doesn't support decimals. Use bc or awk."
checkForDecimals _ _ = return ()

prop_checkDivBeforeMult = verify checkDivBeforeMult "echo $((c/n*100))"
prop_checkDivBeforeMult2 = verifyNot checkDivBeforeMult "echo $((c*100/n))"
prop_checkDivBeforeMult3 = verifyNot checkDivBeforeMult "echo $((c/10*10))"
prop_checkDivBeforeMult4 = verify checkDivBeforeMult "#!/bin/zsh\necho $((c/n*100))"
checkDivBeforeMult params (TA_Binary _ "*" (TA_Binary id "/" _ x) y)
    | not (hasFloatingPoint params) && x /= y =
        info id 2017 "Increase precision by replacing a/b*c with a*c/b."
checkDivBeforeMult _ _ = return ()

prop_checkArithmeticDeref = verify checkArithmeticDeref "echo $((3+$foo))"
prop_checkArithmeticDeref2 = verify checkArithmeticDeref "cow=14; (( s+= $cow ))"
prop_checkArithmeticDeref3 = verifyNot checkArithmeticDeref "cow=1/40; (( s+= ${cow%%/*} ))"
prop_checkArithmeticDeref4 = verifyNot checkArithmeticDeref "(( ! $? ))"
prop_checkArithmeticDeref5 = verifyNot checkArithmeticDeref "(($1))"
prop_checkArithmeticDeref6 = verify checkArithmeticDeref "(( a[$i] ))"
prop_checkArithmeticDeref7 = verifyNot checkArithmeticDeref "(( 10#$n ))"
prop_checkArithmeticDeref8 = verifyNot checkArithmeticDeref "let i=$i+1"
prop_checkArithmeticDeref9 = verifyNot checkArithmeticDeref "(( a[foo] ))"
prop_checkArithmeticDeref10 = verifyNot checkArithmeticDeref "(( a[\\$foo] ))"
prop_checkArithmeticDeref11 = verify checkArithmeticDeref "a[$foo]=wee"
prop_checkArithmeticDeref11b = verifyNot checkArithmeticDeref "declare -A a; a[$foo]=wee"
prop_checkArithmeticDeref12 = verify checkArithmeticDeref "for ((i=0; $i < 3; i)); do true; done"
prop_checkArithmeticDeref13 = verifyNot checkArithmeticDeref "(( $$ ))"
prop_checkArithmeticDeref14 = verifyNot checkArithmeticDeref "(( $! ))"
prop_checkArithmeticDeref15 = verifyNot checkArithmeticDeref "(( ${!var} ))"
prop_checkArithmeticDeref16 = verifyNot checkArithmeticDeref "(( ${x+1} + ${x=42} ))"
prop_checkArithmeticDerefZsh = verifyNot checkArithmeticDeref "#!/bin/zsh\nfmt='#16'; echo $(( [$fmt] 255 ))"
prop_checkArithmeticDerefZsh2 = verify checkArithmeticDeref "#!/bin/zsh\nfmt='#16'; x=1; echo $(( [$fmt] $x ))"
prop_checkArithmeticDerefZshBase = verifyNot checkArithmeticDeref "#!/bin/zsh\nprint -- $(( $base 255 ))"
prop_checkArithmeticDerefZshOperator = verifyNot checkArithmeticDeref "#!/bin/zsh\nprint -- $(( 3 $op 4 ))"
prop_checkArithmeticDerefZshComma = verify checkArithmeticDeref "#!/bin/zsh\nprint -- $(( $x, $y ))"
prop_checkArithmeticDerefZsh3 = verifyNot checkArithmeticDeref "#!/bin/zsh\n(( ZINIT[$entry] * 1000 )); ZINIT[$entry]=1"
prop_checkArithmeticDerefZsh4 = verify checkArithmeticDeref "#!/bin/zsh\na=(1 2); (( a[$i] ))"
prop_checkArithmeticDerefZsh5 = verify checkArithmeticDeref "#!/bin/zsh\ntypeset -a a; a[$i]=1"
prop_checkArithmeticDerefZsh6 = verify checkArithmeticDeref "#!/bin/zsh\n(( words[$i] ))"
prop_checkArithmeticDerefZsh7 = verify checkArithmeticDeref "#!/bin/zsh\nb=1; (( ZINIT[x] + $b ))"
prop_checkArithmeticDerefZshEmptied = verifyNot checkArithmeticDeref "#!/bin/zsh\nf() { local line; h=(); for line in a; do h[$line]=1; done; }"
prop_checkArithmeticDerefZshEmptied2 = verifyNot checkArithmeticDeref "#!/bin/zsh\nlocal -a f; h=(); h[$f[1]]=$f[2]"
prop_checkArithmeticDerefZshAppended = verifyNot checkArithmeticDeref "#!/bin/zsh\nh=(); h+=(k v); h[$k]=1"
prop_checkArithmeticDerefZshEmptiedThenSet = verify checkArithmeticDeref "#!/bin/zsh\nh=(); h=(a b); h[$i]=1"
prop_checkArithmeticDerefZshEmptiedIndexed = verify checkArithmeticDeref "#!/bin/zsh\nlocal -a h; h=(); h[$i]=1"
prop_checkArithmeticDerefZshDeclaredEmpty = verify checkArithmeticDeref "#!/bin/zsh\nlocal -a h=(); h[$i]=1"
prop_checkArithmeticDerefZshFreshEmpty = verify checkArithmeticDeref
    "#!/bin/zsh\nunset h\nh=()\nh[$index]=1"
prop_checkUnusedZshFreshArrayIndex = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nslot=1\nunset lines_out\nlines_out=()\nsysread 'lines_out[slot]'\nprint -r -- \"$lines_out\""
prop_checkUnassignedZshFreshArrayIndex = verifyCodesTree checkUnassignedReferences [2154]
    "#!/bin/zsh\nunset h\nh=()\nprint -r -- $(( h[missing_index] ))"
checkArithmeticDeref params t@(TA_Expansion _ [T_DollarBraced id _ l]) =
    unless (isException (concat $ oversimplify l) || isZshOutputBase || isZshPart) getWarning
  where
    -- zsh: $base and $op in $(( $base 255 )) and $(( 3 $op 4 )) are part of the expression
    isZshPart =
        case NE.toList $ parents params t of
            _ : TA_Sequence _ (_:_:_) : TA_Sequence {} : _ -> shellType params == Zsh
            _ -> False
    -- zsh: the $fmt in $(( [$fmt] x )) holds an output base like #16
    isZshOutputBase =
        case NE.toList $ parents params t of
            _ : TA_Binary _ "[]" base _ : _ -> getId base == getId t
            _ -> False
    isException [] = True
    isException s@(h:_) = any (`elem` "/.:#%?*@$-!+=^,") s || isDigit h
    getWarning = fromMaybe noWarning . msum . NE.map warningFor $ parents params t
    warningFor t =
        case t of
            T_Arithmetic {} -> return normalWarning
            T_DollarArithmetic {} -> return normalWarning
            T_ForArithmetic {} -> return normalWarning
            -- zsh: foo[$x] and foo[x] are different if foo is associative
            TA_Variable _ name _ | isUnknownZshArray name -> return noWarning
            T_Assignment _ _ name (_:_) _ | isUnknownZshArray name -> return noWarning
            T_Assignment {} -> return normalWarning
            T_SimpleCommand {} -> return noWarning
            _ -> Nothing
    isUnknownZshArray name = shellType params == Zsh && not (isZshIndexedNameAt params t name)

    normalWarning = style id 2004 "$/${} is unnecessary on arithmetic variables."
    noWarning = return ()
checkArithmeticDeref _ _ = return ()

prop_checkArithmeticBadOctal1 = verify checkArithmeticBadOctal "(( 0192 ))"
prop_checkArithmeticBadOctal2 = verifyNot checkArithmeticBadOctal "(( 0x192 ))"
prop_checkArithmeticBadOctal3 = verifyNot checkArithmeticBadOctal "(( 1 ^ 0777 ))"
checkArithmeticBadOctal _ t@(TA_Expansion id _) = sequence_ $ do
    str <- getLiteralString t
    guard $ str `matches` octalRE
    return $ err id 2080 "Numbers with leading 0 are considered octal."
  where
    octalRE = mkRegex "^0[0-7]*[8-9]"
checkArithmeticBadOctal _ _ = return ()

prop_checkComparisonAgainstGlob = verify checkComparisonAgainstGlob "[[ $cow == $bar ]]"
prop_checkComparisonAgainstGlob2 = verifyNot checkComparisonAgainstGlob "[[ $cow == \"$bar\" ]]"
prop_checkComparisonAgainstGlob3 = verify checkComparisonAgainstGlob "[ $cow = *foo* ]"
prop_checkComparisonAgainstGlob4 = verifyNot checkComparisonAgainstGlob "[ $cow = foo ]"
prop_checkComparisonAgainstGlob5 = verify checkComparisonAgainstGlob "[[ $cow != $bar ]]"
prop_checkComparisonAgainstGlob6 = verify checkComparisonAgainstGlob "[ $f != /* ]"
prop_checkComparisonAgainstGlob7 = verify checkComparisonAgainstGlob "#!/bin/busybox sh\n[[ $f == *foo* ]]"
prop_checkComparisonAgainstGlob8 = verifyNot checkComparisonAgainstGlob "#!/bin/zsh\n[[ $cow == $bar ]]"
prop_checkComparisonAgainstGlob9 = verify checkComparisonAgainstGlob "#!/bin/zsh\nsetopt globsubst\n[[ $cow == $bar ]]"
prop_checkComparisonAgainstGlob10 = verifyNot checkComparisonAgainstGlob "#!/bin/zsh\nsetopt shwordsplit\n[[ $cow == $bar ]]"
-- In zsh, $bar is compared literally unless written ${~bar} or globsubst is on
checkComparisonAgainstGlob params (TC_Binary _ DoubleBracket _ _ (T_NormalWord _ [T_DollarBraced {}]))
    | shellType params == Zsh && not (hasZshGlobSubst params) = return ()
checkComparisonAgainstGlob _ (TC_Binary _ DoubleBracket op _ (T_NormalWord id [T_DollarBraced _ _ _]))
    | op `elem` ["=", "==", "!="] =
        warn id 2053 $ "Quote the right-hand side of " ++ op ++ " in [[ ]] to prevent glob matching."
checkComparisonAgainstGlob params (TC_Binary _ SingleBracket op _ word)
        | op `elem` ["=", "==", "!="] && isGlob word =
    err (getId word) 2081 msg
  where
    msg = if (shellType params) `elem` [Bash, Ksh, Zsh]  -- Busybox does not support glob matching
            then "[ .. ] can't match globs. Use [[ .. ]] or case statement."
            else "[ .. ] can't match globs. Use a case statement."

checkComparisonAgainstGlob params (TC_Binary _ DoubleBracket op _ word)
        | shellType params == BusyboxSh && op `elem` ["=", "==", "!="] && isGlob word =
    err (getId word) 2330 "BusyBox [[ .. ]] does not support glob matching. Use a case statement."

checkComparisonAgainstGlob _ _ = return ()

prop_checkCaseAgainstGlob1 = verify checkCaseAgainstGlob "case foo in lol$n) foo;; esac"
prop_checkCaseAgainstGlob2 = verify checkCaseAgainstGlob "case foo in $(foo)) foo;; esac"
prop_checkCaseAgainstGlob3 = verifyNot checkCaseAgainstGlob "case foo in *$bar*) foo;; esac"
prop_checkCaseAgainstGlob4 = verifyNot checkCaseAgainstGlob "#!/bin/zsh\nsetopt shwordsplit\ncase foo in $bar|$(baz)) foo;; esac"
prop_checkCaseAgainstGlob5 = verify checkCaseAgainstGlob "#!/bin/zsh\nsetopt globsubst\ncase foo in $bar) foo;; esac"
-- In zsh, the result of an expansion in a pattern matches literally unless globsubst is on
checkCaseAgainstGlob params _ | shellType params == Zsh && not (hasZshGlobSubst params) = return ()
checkCaseAgainstGlob _ t =
    case t of
        (T_CaseExpression _ _ cases) -> mapM_ check cases
        _ -> return ()
  where
    check (_, list, _) = mapM_ check' list
    check' expr@(T_NormalWord _ list)
        -- If it's already a glob, assume that's what the user wanted
        | not (isGlob expr) && any isQuoteableExpansion list =
            warn (getId expr) 2254 "Quote expansions in case patterns to match literally rather than as a glob."
    check' _ = return ()

prop_checkCommarrays1 = verify checkCommarrays "a=(1, 2)"
prop_checkCommarrays2 = verify checkCommarrays "a+=(1,2,3)"
prop_checkCommarrays3 = verifyNot checkCommarrays "cow=(1 \"foo,bar\" 3)"
prop_checkCommarrays4 = verifyNot checkCommarrays "cow=('one,' 'two')"
prop_checkCommarrays5 = verify checkCommarrays "a=([a]=b, [c]=d)"
prop_checkCommarrays6 = verify checkCommarrays "a=([a]=b,[c]=d,[e]=f)"
prop_checkCommarrays7 = verify checkCommarrays "a=(1,2)"
prop_checkCommarraysZsh1 = verifyNot checkCommarrays "#!/bin/zsh\nsuf=( -S , -q ) c=( -qS, )"
prop_checkCommarraysZsh2 = verifyNot checkCommarrays "#!/bin/zsh\nopts=( -t filesystem,volume ) f+=(--bind=tab:up,btab:down) r=(RCS/*,v)"
prop_checkCommarraysZsh3 = verify checkCommarrays "#!/bin/zsh\na=(1, 2, 3)"
prop_checkCommarraysZsh4 = verify checkCommarrays "#!/bin/zsh\na=(1,2,3)"
prop_checkCommarraysZsh5 = verify checkCommarrays "#!/bin/zsh\na=([a]=b, [c]=d)"
prop_checkCommarraysZsh6 = verifyNot checkCommarrays "#!/bin/zsh\na=(on off sha256,verify)"
checkCommarrays params (T_Array id l) =
    when (any (isCommaSeparated . literal) l && (shellType params /= Zsh || isZshList)) $
        warn id 2054 "Use spaces, not commas, to separate array elements."
  where
    -- zsh: options and what's completed often have commas in them, as in
    -- (-S , -q) and (-t filesystem,volume). It's a list if all elements end with
    -- a comma except for the last one, or if it's a single plain word.
    isZshList =
        case l of
            [x] -> isPlainWord x
            _ -> all ((== ",") . take 1 . reverse . literal) $ take (length l - 1) l
    isPlainWord x =
        case x of
            T_IndexedElement {} -> True
            T_NormalWord _ parts -> all isLiteralPart parts && all (`notElem` "-=:") (take 1 (literal x) ++ filter (`elem` "=:") (literal x))
            _ -> False
    isLiteralPart x = case x of
        T_Literal {} -> True
        _ -> False

    literal (T_IndexedElement _ _ l) = literal l
    literal (T_NormalWord _ l) = concatMap literal l
    literal (T_Literal _ str) = str
    literal _ = ""

    isCommaSeparated = elem ','
checkCommarrays _ _ = return ()

prop_checkOrNeq1 = verify checkOrNeq "if [[ $lol -ne cow || $lol -ne foo ]]; then echo foo; fi"
prop_checkOrNeq2 = verify checkOrNeq "(( a!=lol || a!=foo ))"
prop_checkOrNeq3 = verify checkOrNeq "[ \"$a\" != lol || \"$a\" != foo ]"
prop_checkOrNeq4 = verifyNot checkOrNeq "[ a != $cow || b != $foo ]"
prop_checkOrNeq5 = verifyNot checkOrNeq "[[ $a != /home || $a != */public_html/* ]]"
prop_checkOrNeq6 = verify checkOrNeq "[ $a != a ] || [ $a != b ]"
prop_checkOrNeq7 = verify checkOrNeq "[ $a != a ] || [ $a != b ] || true"
prop_checkOrNeq8 = verifyNot checkOrNeq "[[ $a != x || $a != x ]]"
prop_checkOrNeq9 = verifyNot checkOrNeq "[ 0 -ne $FOO ] || [ 0 -ne $BAR ]"
-- This only catches the most idiomatic cases. Fixme?

-- For test-level "or": [ x != y -o x != z ]
checkOrNeq _ (TC_Or id typ op (TC_Binary _ _ op1 lhs1 rhs1 ) (TC_Binary _ _ op2 lhs2 rhs2))
    | (op1 == op2 && (op1 == "-ne" || op1 == "!=")) && lhs1 == lhs2 && rhs1 /= rhs2 && not (any isGlob [rhs1,rhs2]) =
        warn id 2055 $ "You probably wanted " ++ (if typ == SingleBracket then "-a" else "&&") ++ " here, otherwise it's always true."

-- For arithmetic context "or"
checkOrNeq _ (TA_Binary id "||" (TA_Binary _ "!=" word1 _) (TA_Binary _ "!=" word2 _))
    | word1 == word2 =
        warn id 2056 "You probably wanted && here, otherwise it's always true."

-- For command level "or": [ x != y ] || [ x != z ]
checkOrNeq _ (T_OrIf id lhs rhs) = sequence_ $ do
    (lhs1, op1, rhs1) <- getExpr lhs
    (lhs2, op2, rhs2) <- getExpr rhs
    guard $ op1 == op2 && op1 `elem` ["-ne", "!="]
    guard $ lhs1 == lhs2 && rhs1 /= rhs2
    guard . not $ any isGlob [rhs1, rhs2]
    return $ warn id 2252 "You probably wanted && here, otherwise it's always true."
  where
    getExpr x =
        case x of
            T_OrIf _ lhs _ -> getExpr lhs -- Fetches x and y in `T_OrIf x (T_OrIf y z)`
            T_Pipeline _ _ [x] -> getExpr x
            T_Redirecting _ _ c -> getExpr c
            T_Condition _ _ _ c -> getExpr c
            TC_Binary _ _ op lhs rhs -> orient (lhs, op, rhs)
            _ -> Nothing

    -- Swap items so that the constant side is rhs (or Nothing if both/neither is constant)
    orient (lhs, op, rhs) =
        case (isConstant lhs, isConstant rhs) of
            (True, False) -> return (rhs, op, lhs)
            (False, True) -> return (lhs, op, rhs)
            _ -> Nothing


checkOrNeq _ _ = return ()


prop_checkAndEq1 = verifyNot checkAndEq "cow=0; foo=0; if [[ $lol -eq cow && $lol -eq foo ]]; then echo foo; fi"
prop_checkAndEq2 = verifyNot checkAndEq "lol=0 foo=0; (( a==lol && a==foo ))"
prop_checkAndEq3 = verify checkAndEq "[ \"$a\" = lol && \"$a\" = foo ]"
prop_checkAndEq4 = verifyNot checkAndEq "[ a = $cow && b = $foo ]"
prop_checkAndEq5 = verifyNot checkAndEq "[[ $a = /home && $a = */public_html/* ]]"
prop_checkAndEq6 = verify checkAndEq "[ $a = a ] && [ $a = b ]"
prop_checkAndEq7 = verify checkAndEq "[ $a = a ] && [ $a = b ] || true"
prop_checkAndEq8 = verifyNot checkAndEq "[[ $a == x && $a == x ]]"
prop_checkAndEq9 = verifyNot checkAndEq "[ 0 -eq $FOO ] && [ 0 -eq $BAR ]"
prop_checkAndEq10 = verify checkAndEq "(( a == 1 && a == 2 ))"
prop_checkAndEq11 = verify checkAndEq "[ $x -eq 1 ] && [ $x -eq 2 ]"
prop_checkAndEq12 = verify checkAndEq "[ 1 -eq $x ] && [ $x -eq 2 ]"
prop_checkAndEq13 = verifyNot checkAndEq "[ 1 -eq $x ] && [ $x -eq 1 ]"
prop_checkAndEq14 = verifyNot checkAndEq "[ $a = $b ] && [ $a = $c ]"

checkAndEqOperands "-eq" rhs1 rhs2 = isLiteralNumber rhs1 && isLiteralNumber rhs2
checkAndEqOperands op rhs1 rhs2 | op == "=" || op == "=="  = isLiteral rhs1 && isLiteral rhs2
checkAndEqOperands _ _ _ = False

-- For test-level "and": [ x = y -a x = z ]
checkAndEq _ (TC_And id typ op (TC_Binary _ _ op1 lhs1 rhs1 ) (TC_Binary _ _ op2 lhs2 rhs2))
    | op1 == op2 && lhs1 == lhs2 && rhs1 /= rhs2 && checkAndEqOperands op1 rhs1 rhs2 =
        warn id 2333 $ "You probably wanted " ++ (if typ == SingleBracket then "-o" else "||") ++ " here, otherwise it's always false."

-- For arithmetic context "and"
checkAndEq _ (TA_Binary id "&&" (TA_Binary _ "==" lhs1 rhs1) (TA_Binary _ "==" lhs2 rhs2))
    | lhs1 == lhs2 && isLiteralNumber rhs1 && isLiteralNumber rhs2 =
        warn id 2334 "You probably wanted || here, otherwise it's always false."

-- For command level "and": [ x = y ] && [ x = z ]
checkAndEq _ (T_AndIf id lhs rhs) = sequence_ $ do
    (lhs1, op1, rhs1) <- getExpr lhs
    (lhs2, op2, rhs2) <- getExpr rhs
    guard $ op1 == op2
    guard $ lhs1 == lhs2 && rhs1 /= rhs2
    guard $ checkAndEqOperands op1 rhs1 rhs2
    return $ warn id 2333 "You probably wanted || here, otherwise it's always false."
  where
    getExpr x =
        case x of
            T_AndIf _ lhs _ -> getExpr lhs -- Fetches x and y in `T_AndIf x (T_AndIf y z)`
            T_Pipeline _ _ [x] -> getExpr x
            T_Redirecting _ _ c -> getExpr c
            T_Condition _ _ _ c -> getExpr c
            TC_Binary _ _ op lhs rhs -> orient (lhs, op, rhs)
            _ -> Nothing

    -- Swap items so that the constant side is rhs (or Nothing if both/neither is constant)
    orient (lhs, op, rhs) =
        case (isConstant lhs, isConstant rhs) of
            (True, False) -> return (rhs, op, lhs)
            (False, True) -> return (lhs, op, rhs)
            _ -> Nothing


checkAndEq _ _ = return ()


prop_checkValidCondOps1 = verify checkValidCondOps "[[ a -xz b ]]"
prop_checkValidCondOps2 = verify checkValidCondOps "[ -M a ]"
prop_checkValidCondOps2a = verifyNot checkValidCondOps "[ 3 \\> 2 ]"
prop_checkValidCondOps3 = verifyNot checkValidCondOps "[ 1 = 2 -a 3 -ge 4 ]"
prop_checkValidCondOps4 = verifyNot checkValidCondOps "[[ ! -v foo ]]"
prop_checkValidCondOps5 = verifyNot checkValidCondOps "[ \\! -e foo ]"
prop_checkValidCondOps6 = verifyNot checkValidCondOps "[ '!' -e foo ]"
prop_checkValidCondOps7 = verifyNot checkValidCondOps "#!/bin/zsh\n[[ -prefix - ]]"
prop_checkValidCondOps8 = verify checkValidCondOps "[[ -prefix - ]]"
prop_checkValidCondOps9 = verifyNot checkValidCondOps "#!/bin/zsh\n[[ foo -pcre-match ^f ]]\n[[ -prefix 1 pat ]]"
prop_checkValidCondOps10 = verify checkValidCondOps "#!/bin/zsh\n[[ foo -pcre-matches ^f ]]"
checkValidCondOps params (TC_Binary id _ s _ _)
    | s `notElem` binaryTestOps && not (isZshModuleCondition params s) =
        warn id 2057 "Unknown binary operator."
checkValidCondOps params (TC_Unary id _ s _)
    | s `notElem` unaryTestOps && not (isZshModuleCondition params s) =
        warn id 2058 "Unknown unary operator."
checkValidCondOps _ _ = return ()

-- zsh's conditions from modules: -pcre-match and -regex-match as in
-- [[ $x -pcre-match re ]], and the ones for completion widgets, as in
-- [[ -prefix 1 pattern ]]
isZshModuleCondition params op =
    shellType params == Zsh &&
        op `elem` ["-pcre-match", "-regex-match", "-prefix", "-suffix", "-after", "-between"]

prop_checkUuoeVar1 = verify checkUuoeVar "for f in $(echo $tmp); do echo lol; done"
prop_checkUuoeVar2 = verify checkUuoeVar "date +`echo \"$format\"`"
prop_checkUuoeVar3 = verifyNot checkUuoeVar "foo \"$(echo -e '\r')\""
prop_checkUuoeVar4 = verifyNot checkUuoeVar "echo $tmp"
prop_checkUuoeVar5 = verify checkUuoeVar "foo \"$(echo \"$(date) value:\" $value)\""
prop_checkUuoeVar6 = verifyNot checkUuoeVar "foo \"$(echo files: *.png)\""
prop_checkUuoeVar7 = verifyNot checkUuoeVar "foo $(echo $(bar))" -- covered by 2005
prop_checkUuoeVar8 = verifyNot checkUuoeVar "#!/bin/sh\nz=$(echo)"
prop_checkUuoeVar9 = verify checkUuoeVar "foo $(echo $(<file))"
prop_checkUuoeVarZshSplitLoop = verifyNot checkUuoeVar "#!/bin/zsh\nfor p in $(echo $inst); do brew install $p; done"
prop_checkUuoeVarZshSplitArray = verifyNot checkUuoeVar "#!/bin/zsh\nlocal IFS=/\nlocal old=( $(echo \"$OLDPWD\") )"
prop_checkUuoeVarZshSplitArgument = verifyNot checkUuoeVar "#!/bin/zsh\nbrew install $(echo $selected)"
prop_checkUuoeVarZshScalar = verify checkUuoeVar "#!/bin/zsh\nx=$(echo $y)"
prop_checkUuoeVarZshQuoted = verify checkUuoeVar "#!/bin/zsh\nfoo \"$(echo $y)\""
prop_checkUuoeVarZshLiteral = verify checkUuoeVar "#!/bin/zsh\nfor p in $(echo a b); do :; done"
prop_checkUuoeVarZshShWordSplit = verify checkUuoeVar "#!/bin/zsh\nsetopt shwordsplit\nfor p in $(echo $inst); do :; done"
prop_checkUuoeVarBashSplit = verify checkUuoeVar "#!/bin/bash\nfor p in $(echo $inst); do :; done"
prop_checkUuoeVarZshPositional = verifyNot checkUuoeVar "#!/bin/zsh\nfor p in $(echo $1); do :; done"
prop_checkUuoeVarZshArray = verify checkUuoeVar "#!/bin/zsh\nlist=(a b)\nfor p in $(echo $list); do :; done"
prop_checkUuoeVarZshDeclaredArray = verify checkUuoeVar "#!/bin/zsh\nlocal list\nlist=(a b)\nfor p in $(echo $list); do :; done"
prop_checkUuoeVarZshArrayGotString = verify checkUuoeVar "#!/bin/zsh\nlocal -a list\nlist=$(cmd)\nfor p in $(echo $list); do :; done"
prop_checkUuoeVarZshSpecialArray = verify checkUuoeVar "#!/bin/zsh\nfor d in $(echo $path); do :; done"
prop_checkUuoeVarZshForcedSplit = verify checkUuoeVar "#!/bin/zsh\nfor p in $(echo ${=inst}); do :; done"
prop_checkUuoeVarZshNested = verify checkUuoeVar "#!/bin/zsh\nfor p in $(echo $(cmd) x); do :; done"
prop_checkUuoeVarZshLocalSplit = verify checkUuoeVar
    "#!/bin/zsh\nf() { setopt localoptions shwordsplit; local s='one two'; print $(echo $s); }"
prop_checkUuoeVarZshLocalEmulation = verify checkUuoeVar
    "#!/bin/zsh\nf() { emulate -L sh; s='one two'; print $(echo $s); }"
prop_checkUuoeVarZshDifferentTypes = verify checkUuoeVar
    "#!/bin/zsh\nf() { local -a items=(one two); print $(echo $items); }\ng() { local items=three; print $items; }"
prop_checkUuoeVarZshEmptyIfs = verify checkUuoeVar
    "#!/bin/zsh\nIFS=''\ns='one two'\nprint $(echo $s)"
prop_checkUuoeVarZshHereString = verify checkUuoeVar "#!/bin/zsh\ncat <<< $(echo $value)"
prop_checkUuoeVarZshRedirection = verify checkUuoeVar "#!/bin/zsh\nprint > $(echo $file)"
checkUuoeVar params p =
    case p of
        T_Backticked id [cmd] -> check id cmd
        T_DollarExpansion id [cmd] -> check id cmd
        _ -> return ()
  where
    couldBeOptimized f = case f of
        T_Glob {} -> False
        T_Extglob {} -> False
        T_BraceExpansion {} -> False
        T_NormalWord _ l -> all couldBeOptimized l
        T_DoubleQuoted _ l -> all couldBeOptimized l
        _ -> True

    check id (T_Pipeline _ _ [T_Redirecting _ _ c]) = warnForEcho id c
    check _ _ = return ()
    isCovered first rest = null rest && tokenIsJustCommandOutput first
    warnForEcho id = checkUnqualifiedCommand "echo" $ \_ vars ->
        case vars of
          (first:rest) ->
            unless (isCovered first rest || "-" `isPrefixOf` onlyLiteralString first || zshSplitsOutput vars) $
                when (all couldBeOptimized vars) $ style id 2116
                    "Useless echo? Instead of 'cmd $(echo foo)', just use 'cmd foo'."
          _ -> return ()

    -- zsh: an unquoted $(echo $x) is split on IFS, while $x is not split, so
    -- the echo is what splits a string into words there, as in
    -- for p in $(echo $selected) or parts=( $(echo "$PWD") ) with IFS=/
    zshSplitsOutput [arg]
        | isNativeZsh params, isSplitWord, not (zshMayChangeExpansionAt params p)
        , [T_DollarBraced _ _ body] <- getWordParts arg =
            let text = concat $ oversimplify body
                name = getBracedReference text
                scalar = text == name && not (name `elem` zshArrayVariables ||
                            S.member name (zshArrayAssignments params))
            in scalar && (isVariableName name || not (null name) && all isDigit name)
                && not (unchangedLiteral name)
    zshSplitsOutput _ = False

    -- When the nearby value is literal and has no IFS character, leading
    -- option, or escape for echo to interpret, the echo is still redundant.
    unchangedLiteral name = fromMaybe False $ do
        ifs <- Map.lookup "IFS" prior
        value <- Map.lookup name prior
        return $ not (null value) && not ("-" `isPrefixOf` value)
            && all (`notElem` ('\\':'\n':'\r':ifs)) value
    prior = zshPriorLiteralValues params p

    isSplitWord = case NE.toList $ getPath (parentMap params) p of
        _ : word@(T_NormalWord _ [part]) : parent : _ | getId p == getId part -> case parent of
            T_SimpleCommand _ _ (_:args) -> any ((== getId word) . getId) args
            T_Array {} -> True
            T_ForIn {} -> True
            T_SelectIn {} -> True
            _ -> False
        _ -> False


prop_checkTestRedirects1 = verify checkTestRedirects "test 3 > 1"
prop_checkTestRedirects2 = verifyNot checkTestRedirects "test 3 \\> 1"
prop_checkTestRedirects3 = verify checkTestRedirects "/usr/bin/test $var > $foo"
prop_checkTestRedirects4 = verifyNot checkTestRedirects "test 1 -eq 2 2> file"
checkTestRedirects _ (T_Redirecting id redirs cmd) | cmd `isCommand` "test" =
    mapM_ check redirs
  where
    check t =
        when (suspicious t) $
            warn (getId t) 2065 "This is interpreted as a shell file redirection, not a comparison."
    suspicious t = -- Ignore redirections of stderr because these are valid for squashing e.g. int errors,
        case t of  -- and >> and similar redirections because these are probably not comparisons.
            T_FdRedirect _ fd (T_IoFile _ op _) -> fd /= "2" && isComparison op
            _ -> False
    isComparison t =
        case t of
            T_Greater _ -> True
            T_Less _ -> True
            _ -> False
checkTestRedirects _ _ = return ()

prop_checkPS11 = verify checkPS1Assignments "PS1='\\033[1;35m\\$ '"
prop_checkPS11a = verify checkPS1Assignments "export PS1='\\033[1;35m\\$ '"
prop_checkPSf2 = verify checkPS1Assignments "PS1='\\h \\e[0m\\$ '"
prop_checkPS13 = verify checkPS1Assignments "PS1=$'\\x1b[c '"
prop_checkPS14 = verify checkPS1Assignments "PS1=$'\\e[3m; '"
prop_checkPS14a = verify checkPS1Assignments "export PS1=$'\\e[3m; '"
prop_checkPS15 = verifyNot checkPS1Assignments "PS1='\\[\\033[1;35m\\]\\$ '"
prop_checkPS16 = verifyNot checkPS1Assignments "PS1='\\[\\e1m\\e[1m\\]\\$ '"
prop_checkPS17 = verifyNot checkPS1Assignments "PS1='e033x1B'"
prop_checkPS18 = verifyNot checkPS1Assignments "PS1='\\[\\e\\]'"
checkPS1Assignments _ (T_Assignment _ _ "PS1" _ word) = warnFor word
  where
    warnFor word =
        let contents = concat $ oversimplify word in
            when (containsUnescaped contents) $
                info (getId word) 2025 "Make sure all escape sequences are enclosed in \\[..\\] to prevent line wrapping issues"
    containsUnescaped s =
        let unenclosed = subRegex enclosedRegex s "" in
           isJust $ matchRegex escapeRegex unenclosed
    enclosedRegex = mkRegex "\\\\\\[.*\\\\\\]" -- FIXME: shouldn't be eager
    escapeRegex = mkRegex "\\\\x1[Bb]|\\\\e|\x1B|\\\\033"
checkPS1Assignments _ _ = return ()

prop_checkBackticks1 = verify checkBackticks "echo `foo`"
prop_checkBackticks2 = verifyNot checkBackticks "echo $(foo)"
prop_checkBackticks3 = verifyNot checkBackticks "echo `#inlined comment` foo"
checkBackticks params (T_Backticked id list) | not (null list) =
    addComment $
        makeCommentWithFix StyleC id 2006  "Use $(...) notation instead of legacy backticks `...`."
            (fixWith [replaceStart id params 1 "$(", replaceEnd id params 1 ")"])
checkBackticks _ _ = return ()


prop_checkBadParameterSubstitution1 = verify checkBadParameterSubstitution "${foo$n}"
prop_checkBadParameterSubstitution2 = verifyNot checkBadParameterSubstitution "${foo//$n/lol}"
prop_checkBadParameterSubstitution3 = verify checkBadParameterSubstitution "${$#}"
prop_checkBadParameterSubstitution4 = verify checkBadParameterSubstitution "${var${n}_$((i%2))}"
prop_checkBadParameterSubstitution5 = verifyNot checkBadParameterSubstitution "${bar}"
prop_checkBadParameterSubstitution6 = verify checkBadParameterSubstitution "${\"bar\"}"
prop_checkBadParameterSubstitution7 = verify checkBadParameterSubstitution "${{var}"
prop_checkBadParameterSubstitution8 = verify checkBadParameterSubstitution "${$(x)//x/y}"
prop_checkBadParameterSubstitution9 = verifyNot checkBadParameterSubstitution "$# ${#} $! ${!} ${!#} ${#!}"
prop_checkBadParameterSubstitution10 = verify checkBadParameterSubstitution "${'foo'}"
prop_checkBadParameterSubstitution11 = verify checkBadParameterSubstitution "${${x%.*}##*/}"

prop_checkBadParameterSubstitution12 = verifyNot checkBadParameterSubstitution "#!/bin/zsh\necho ${(f)x} ${${x%.*}##*/} ${$(cmd):u} ${+x} ${=x} ${~x} ${^x} ${${x}}"
prop_checkBadParameterSubstitution13 = verify checkBadParameterSubstitution "#!/bin/zsh\necho ${\"x\"}"
prop_checkBadParameterSubstitution14 = verify checkBadParameterSubstitution "#!/bin/zsh\necho ${{x}}"
prop_checkBadParameterSubstitution15 = verify checkBadParameterSubstitution "#!/bin/zsh\necho ${foo$n}"
checkBadParameterSubstitution params t =
    case t of
        (T_DollarBraced i _ (T_NormalWord _ contents@(first:_))) ->
            if isIndirection contents && not (zshNesting contents)
            then err i 2082 $ if shellType params == Zsh
                then "To expand via indirection, use ${(P)name}."
                else "To expand via indirection, use arrays, ${!name} or (for sh only) eval."
            else if shellType params == Zsh
                then checkFirstZsh first
                else checkFirst first
        _ -> return ()

  where

    isIndirection vars =
        let list = mapMaybe isIndirectionPart vars in
            not (null list) && and list

    -- In zsh, ${${x}} and ${$x} are nested expansions, while ${foo$n} is still invalid
    zshNesting vars = shellType params == Zsh && not (any isLiteral vars)
    isLiteral t = case t of T_Literal {} -> True; _ -> False

    isIndirectionPart t =
        case t of T_DollarExpansion {} ->  Just True
                  T_Backticked {} ->       Just True
                  T_DollarBraced {} ->     Just True
                  T_DollarArithmetic {} -> Just True
                  T_Literal _ s -> if all isVariableChar s
                                    then Nothing
                                    else Just False
                  _ -> Just False

    -- zsh allows flags like ${(f)x} and ${+x}, nested expansions like
    -- ${${x}} and ${$(cmd)}, but not quotes or braces right after the ${
    checkFirstZsh t =
        case t of
            -- Names in a namespace, as in ${.shadow.stack}
            T_Literal _ ('.':c:_) | isVariableStartChar c -> return ()
            T_Literal id (c:_) ->
                unless (isVariableChar c || isSpecialVariableChar c || c `elem` "(+=~^") $
                    err id 2296 $ "Parameter expansions can't start with " ++ e4m [c] ++ ". Double check syntax."
            T_DoubleQuoted id [T_Literal _ s] | isVariable s ->
                err id 2297 "Double quotes must be outside ${}: ${\"invalid\"} vs \"${valid}\"."
            _ -> return ()

    checkFirst t =
        case t of
            T_Literal id (c:_) ->
                if isVariableChar c || isSpecialVariableChar c
                then return ()
                else err id 2296 $ "Parameter expansions can't start with " ++ e4m [c] ++ ". Double check syntax."

            T_ParamSubSpecialChar {} -> return ()

            T_DoubleQuoted id [T_Literal _ s] | isVariable s ->
                err id 2297 "Double quotes must be outside ${}: ${\"invalid\"} vs \"${valid}\"."

            T_DollarBraced id braces _ | isUnmodifiedParameterExpansion t ->
                err id 2298 $
                    (if braces then "${${x}}" else "${$x}")
                      ++ " is invalid. For expansion, use ${x}. For indirection, use arrays, ${!x} or (for sh) eval."

            T_DollarBraced {} ->
                err (getId t) 2299 "Parameter expansions can't be nested. Use temporary variables."

            _ | isCommandSubstitution t ->
                err (getId t) 2300 "Parameter expansion can't be applied to command substitutions. Use temporary variables."

            _ -> err (getId t) 2301 $ "Parameter expansion starts with unexpected " ++ name t ++ ". Double check syntax."

    isVariable str =
        case str of
            [c] -> isVariableStartChar c || isSpecialVariableChar c || isDigit c
            x -> isVariableName x

    name t =
        case t of
            T_SingleQuoted {} -> "quotes"
            T_DoubleQuoted {} -> "quotes"
            _ -> "syntax"


prop_checkInexplicablyUnquoted1 = verify checkInexplicablyUnquoted "echo 'var='value';'"
prop_checkInexplicablyUnquoted2 = verifyNot checkInexplicablyUnquoted "'foo'*"
prop_checkInexplicablyUnquoted3 = verifyNot checkInexplicablyUnquoted "wget --user-agent='something'"
prop_checkInexplicablyUnquoted4 = verify checkInexplicablyUnquoted "echo \"VALUES (\"id\")\""
prop_checkInexplicablyUnquoted5 = verifyNot checkInexplicablyUnquoted "\"$dir\"/\"$file\""
prop_checkInexplicablyUnquoted6 = verifyNot checkInexplicablyUnquoted "\"$dir\"some_stuff\"$file\""
prop_checkInexplicablyUnquoted7 = verifyNot checkInexplicablyUnquoted "${dir/\"foo\"/\"bar\"}"
prop_checkInexplicablyUnquoted8 = verifyNot checkInexplicablyUnquoted "  'foo'\\\n  'bar'"
prop_checkInexplicablyUnquoted9 = verifyNot checkInexplicablyUnquoted "[[ $x =~ \"foo\"(\"bar\"|\"baz\") ]]"
prop_checkInexplicablyUnquoted10 = verifyNot checkInexplicablyUnquoted "cmd ${x+--name=\"$x\" --output=\"$x.out\"}"
prop_checkInexplicablyUnquoted11 = verifyNot checkInexplicablyUnquoted "echo \"foo\"/\"bar\""
prop_checkInexplicablyUnquoted12 = verifyNot checkInexplicablyUnquoted "declare \"foo\"=\"bar\""
prop_checkInexplicablyUnquotedZsh1 = verifyNot checkInexplicablyUnquoted "#!/bin/zsh\narr=( \"$num\"b:\"$(($num / 2)) mega bytes\" )"
prop_checkInexplicablyUnquotedZsh2 = verifyNot checkInexplicablyUnquoted "#!/bin/zsh\n_arguments \"(- *)\"--version\"[show version]\" \"-m[mode]\":mode:\"(a b)\""
prop_checkInexplicablyUnquotedZsh3 = verify checkInexplicablyUnquoted "#!/bin/zsh\necho \"Use \"--help\" for help\""
prop_checkInexplicablyUnquotedZsh5 = verifyNot checkInexplicablyUnquoted "#!/bin/zsh\nfg=( \"[38;5;\"${^codes}\"m\" \"a\"$^b\"c\" )"
prop_checkInexplicablyUnquotedZsh6 = verify checkInexplicablyUnquoted "#!/bin/zsh\nfg=( \"[38;5;\"${codes}\"m\" )"
prop_checkInexplicablyUnquotedZsh4 = verify checkInexplicablyUnquoted "#!/bin/bash\necho \"$num\"b:\"$(($num / 2)) mega bytes\""
prop_checkInexplicablyUnquotedZshIndexed = verify checkInexplicablyUnquoted
    "#!/bin/zsh\nitems[2]='a b'; items[3]=c; print \"[\"$items\"]\""
prop_checkInexplicablyUnquotedZshTemporary = verify checkInexplicablyUnquoted
    "#!/bin/zsh\nf() { items=scalar command true; print \"[\"$items\"]\"; }"
prop_checkInexplicablyUnquotedZshOtherScope = verify checkInexplicablyUnquoted
    "#!/bin/zsh\nf() { local items=scalar; }; g() { print \"[\"$items\"]\"; }"
prop_checkInexplicablyUnquotedZshTied = verify checkInexplicablyUnquoted
    "#!/bin/zsh\ntypeset -T SCALAR items; SCALAR='a:b'; print \"[\"$items\"]\""
prop_checkInexplicablyUnquotedZshArrayModifier = verify checkInexplicablyUnquoted
    "#!/bin/zsh\nitems=scalar; : ${(A)items::=a b}; print \"[\"$items\"]\""
prop_checkInexplicablyUnquotedZsh8 = verify checkInexplicablyUnquoted "#!/bin/zsh\nf() { local info=(a b); print \"[\"$info\"]\"; }"
prop_checkInexplicablyUnquotedZsh9 = verify checkInexplicablyUnquoted "#!/bin/zsh\nsetopt shwordsplit\ninfo=$(cmd); print \"[\"$info\"]\""
prop_checkInexplicablyUnquotedZsh10 = verify checkInexplicablyUnquoted "#!/bin/zsh\nf() { setopt localoptions shwordsplit; info=$(cmd); print \"[\"$info\"]\"; }"
prop_checkInexplicablyUnquotedZsh11 = verify checkInexplicablyUnquoted "#!/bin/zsh\ninfo=$(cmd); print \"[\"$(cmd)\"]\""
prop_checkInexplicablyUnquotedZsh12 = verify checkInexplicablyUnquoted "#!/bin/zsh\ninfo=$(cmd); print \"[\"${=info}\"]\""
prop_checkInexplicablyUnquotedZsh13 = verify checkInexplicablyUnquoted "#!/bin/bash\ninfo=$(cmd); echo \"[\"$info\"]\""
checkInexplicablyUnquoted params (T_NormalWord id tokens) = mapM_ check (tails tokens)
  where
    check (T_SingleQuoted _ _:T_Literal id str:_)
        | not (null str) && all isAlphaNum str =
        info id 2026 "This word is outside of quotes. Did you intend to 'nest '\"'single quotes'\"' instead'? "

    check (T_DoubleQuoted _ a:trapped:T_DoubleQuoted _ b:_) =
        case trapped of
            T_DollarExpansion id _ -> warnAboutExpansion id
            -- zsh: "a"${^array}"b" adds the text to each element, which wouldn't
            -- work in quotes.
            T_DollarBraced id _ l | not (shellType params == Zsh && "^" `isPrefixOf` concat (oversimplify l)) ->
                warnAboutExpansion id
            T_Literal id s
                | not (quotesSingleThing a && quotesSingleThing b
                    || isZshSpec a s b
                    || s `elem` ["=", ":", "/"]
                    || isSpecial (NE.toList $ getPath (parentMap params) trapped)
                ) ->
                    warnAboutLiteral id
            _ -> return ()

    check _ = return ()

    -- Regexes for [[ .. =~ re ]] are parsed with metacharacters like ()| as unquoted
    -- literals. The same is true for ${x+"foo" "bar"}. Avoid overtriggering on these.
    isSpecial t =
        case t of
            (T_Redirecting {} : _) -> False
            T_DollarBraced {} : _ -> True
            (a:(TC_Binary _ _ "=~" lhs rhs):rest) -> getId a == getId rhs
            _:rest -> isSpecial rest
            _ -> False

    -- If the surrounding quotes quote single things, like "$foo"_and_then_some_"$stuff",
    -- the quotes were probably intentional and harmless.
    quotesSingleThing x = case x of
        [T_DollarExpansion _ _] -> True
        [T_DollarBraced _ _ _] -> True
        [T_Backticked _ _] -> True
        _ -> False

    -- zsh: "$num"k:"$kb kilobytes" and parts of a spec for _arguments, like
    -- "(- *)"--version"[show version]" and "[set the mode]":mode:"(a b)"
    isZshSpec a s b = shellType params == Zsh && (
        quotesSingleThing a || quotesSingleThing b
        || lastLiteral a == Just ')' && firstLiteral b == Just '['
        || lastLiteral a == Just ']' && ":" `isPrefixOf` s)
    firstLiteral x = case x of
        T_Literal _ (c:_) : _ -> Just c
        _ -> Nothing
    lastLiteral x = case reverse x of
        T_Literal _ s@(_:_) : _ -> Just $ last s
        _ -> Nothing

    warnAboutExpansion id =
        warn id 2027 "The surrounding quotes actually unquote this. Remove or escape them."
    warnAboutLiteral id =
        warn id 2140 "Word is of the form \"A\"B\"C\" (B indicated). Did you mean \"ABC\" or \"A\\\"B\\\"C\"?"
checkInexplicablyUnquoted _ _ = return ()

prop_checkTildeInQuotes1 = verify checkTildeInQuotes "var=\"~/out.txt\""
prop_checkTildeInQuotes2 = verify checkTildeInQuotes "foo > '~/dir'"
prop_checkTildeInQuotes4 = verifyNot checkTildeInQuotes "~/file"
prop_checkTildeInQuotes5 = verifyNot checkTildeInQuotes "echo '/~foo/cow'"
prop_checkTildeInQuotes6 = verifyNot checkTildeInQuotes "awk '$0 ~ /foo/'"
prop_checkTildeInQuotesZsh1 = verifyNot checkTildeInQuotes "#!/bin/zsh\n[[ $x == '~/'* || $x == ('~'|\"~/\"*) ]]"
prop_checkTildeInQuotesZsh2 = verifyNot checkTildeInQuotes "#!/bin/zsh\nrc=\"~/.muttrc\"; cat ${~rc}"
prop_checkTildeInQuotesZsh3 = verify checkTildeInQuotes "#!/bin/zsh\nrc=\"~/.muttrc\"; cat ${rc}"
prop_checkTildeInQuotesZsh4 = verify checkTildeInQuotes "#!/bin/zsh\n[[ $x == '~/foo' ]]"
prop_checkTildeInQuotesZsh5 = verify checkTildeInQuotes "#!/bin/zsh\nls '~/'*"
prop_checkTildeInQuotesZsh6 = verifyNot checkTildeInQuotes "#!/bin/zsh\ncase $x in '~/'*) foo ;; esac"
prop_checkTildeInQuotesZsh7 = verify checkTildeInQuotes "#!/bin/bash\nrc=\"~/.muttrc\"; cat ${~rc}"
prop_checkTildeInQuotesZshInPlace = verifyNot checkTildeInQuotes
    "#!/bin/zsh\nrc='~/.config'; rc=${~rc}; cat \"$rc\""
prop_checkTildeInQuotesZshLateExpansion = verify checkTildeInQuotes
    "#!/bin/zsh\nrc='~/.config'; cat \"$rc\"; rc=${~rc}; cat \"$rc\""
prop_checkTildeInQuotesZshConditionalExpansion = verify checkTildeInQuotes
    "#!/bin/zsh\nrc='~/.config'; if ready; then rc=${~rc}; fi; cat \"$rc\""
prop_checkTildeInQuotesZshMixedUse = verify checkTildeInQuotes
    "#!/bin/zsh\nrc='~/.config'; cat ${~rc}; cat \"$rc\""
prop_checkTildeInQuotesZshMessage = verifyNot checkTildeInQuotes "#!/bin/zsh\necho '~/.zshrc.local is deprecated'"
prop_checkTildeInQuotesZshPath = verify checkTildeInQuotes "#!/bin/zsh\necho '~/.zshrc.local'"
prop_checkTildeInQuotesZshExpected = verifyNot checkTildeInQuotes
    "#!/bin/zsh\nassert_eq \"~/foo\" \"$out\" 'print ~ form'"
prop_checkTildeInQuotesZshCamelAssert = verifyNot checkTildeInQuotes
    "#!/bin/zsh\nassertEquals \"~/foo\" \"$out\" 'display ~ for HOME'"
prop_checkTildeInQuotesZshAssertPath = verify checkTildeInQuotes
    "#!/bin/zsh\nassert_file_exists \"~/config\""
prop_checkTildeInQuotesZshAssertExpectedPath = verify checkTildeInQuotes
    "#!/bin/zsh\nassert_eq \"~/config\" \"$HOME/config\""
prop_checkTildeInQuotesZshCapturedPath = verify checkTildeInQuotes
    "#!/bin/zsh\nconfig=$(printf '%s' '~/my project')"
prop_checkTildeInQuotesZshCapturedMessage = verify checkTildeInQuotes
    "#!/bin/zsh\nconfig=$(print '~/project is deprecated')"
prop_checkTildeInQuotesZshSpacedPath = verify checkTildeInQuotes
    "#!/bin/zsh\necho '~/my project'"
prop_checkTildeInQuotesZshOtherCommand = verify checkTildeInQuotes "#!/bin/zsh\ncp file \"~/foo bar\""
prop_checkTildeInQuotesBashMessage = verify checkTildeInQuotes "#!/bin/bash\necho '~/.bashrc is deprecated'"
checkTildeInQuotes params = check
  where
    verify word id str@('~':'/':_) = unless (shellType params == Zsh && (isPrefixTest word str || isExpandedLater word || isShownText word)) $
        warn id 2088 "Tilde does not expand in quotes. Use $HOME."
    verify _ _ _ = return ()

    path = NE.toList . getPath (parentMap params)
    -- Look for explicit prose or an assertion about the displayed form.
    -- Spaces alone also occur in paths, and print/printf can create data.
    isShownText word = case path word of
        _ : cmd@(T_SimpleCommand _ _ (_:args)) : ancestors
            | Just c <- map toLower <$> getCommandName cmd ->
                case args of
                    expected : _ : message : _
                        | c `elem` stringAssertions, getId word == getId expected ->
                            maybe False (\s -> any (`isInfixOf` s) ["print ~", "display ~"])
                                (getLiteralString message)
                    _ : _
                        | c `elem` ["echo", "print", "printf"], any ((== getId word) . getId) args ->
                            not (any capturesOutput ancestors || any isFlag args)
                            && maybe False (" is deprecated" `isInfixOf`) (getLiteralString word)
                    _ -> False
        _ -> False
    stringAssertions = ["assert_eq", "assertequals", "assert_contains", "assert_not_contains"]
    capturesOutput t = case t of
        T_Redirecting _ (_:_) _ -> True
        T_Pipeline _ _ (_:_:_) -> True
        T_DollarExpansion {} -> True
        T_DollarBraceCommandExpansion {} -> True
        T_Backticked {} -> True
        T_ProcSub {} -> True
        _ -> False
    -- zsh: [[ $x == '~/'* ]] looks for a tilde
    isPrefixTest word str = str == "~/" && length (getWordParts word) > 1 && any isPattern (zip ancestors $ drop 1 ancestors)
      where ancestors = path word
    isPattern (child, parent) =
        case parent of
            TC_Binary _ DoubleBracket op _ rhs -> op `elem` ["=", "==", "!="] && getId rhs == getId child
            T_CaseExpression _ subject _ -> getId subject /= getId child
            _ -> False
    -- A quoted path can be intended if all simple uses explicitly expand it,
    -- or if the next statement normalizes this assignment in place.
    isExpandedLater word = case path word of
        _ : assignment@(T_Assignment _ Assign name [] _) : _ ->
            Map.lookup name tildeUses == Just True || isNormalizedNext assignment name
        _ -> False
    isNormalizedNext assignment name =
        case path assignment of
            _ : T_SimpleCommand _ [_] [] : T_Redirecting _ [] _ : statement@T_Pipeline {} : _ ->
                maybe False (normalizes name) (Map.lookup (getId statement) nextStatement)
            _ -> False
    nextStatement = Map.fromList [(getId before, after) | (before, after) <- adjacentStatements (rootNode params)]
    normalizes name (T_Pipeline _ [] [T_Redirecting _ [] (T_SimpleCommand _ [T_Assignment _ Assign target [] value] [])]) =
        name == target && case getWordParts value of
            [T_DollarBraced _ _ body] -> concat (oversimplify body) == '~':name
            _ -> False
    normalizes _ _ = False
    tildeUses = Map.fromListWith (&&)
        [ (name, expandsTilde)
        | Reference (_, T_DollarBraced _ _ body, _) <- variableFlow params
        , let text = concat $ oversimplify body
              (expandsTilde, rest) = case stripPrefix "~" text of
                  Just value -> (True, value)
                  _ -> (False, text)
              name = takeWhile isVariableChar rest
        , isVariableName name ]

    check word@(T_NormalWord _ (T_SingleQuoted id str:_)) =
        verify word id str
    check word@(T_NormalWord _ (T_DoubleQuoted _ (T_Literal id str:_):_)) =
        verify word id str
    check _ = return ()

prop_checkLonelyDotDash1 = verify checkLonelyDotDash "./ file"
prop_checkLonelyDotDash2 = verifyNot checkLonelyDotDash "./file"
checkLonelyDotDash _ t@(T_Redirecting id _ _)
    | isUnqualifiedCommand t "./" =
        err id 2083 "Don't add spaces after the slash in './file'."
checkLonelyDotDash _ _ = return ()


prop_checkSpuriousExec1 = verify checkSpuriousExec "exec foo; true"
prop_checkSpuriousExec2 = verify checkSpuriousExec "if a; then exec b; exec c; fi"
prop_checkSpuriousExec3 = verifyNot checkSpuriousExec "echo cow; exec foo"
prop_checkSpuriousExec4 = verifyNot checkSpuriousExec "if a; then exec b; fi"
prop_checkSpuriousExec5 = verifyNot checkSpuriousExec "exec > file; cmd"
prop_checkSpuriousExec6 = verify checkSpuriousExec "exec foo > file; cmd"
prop_checkSpuriousExec7 = verifyNot checkSpuriousExec "exec file; echo failed; exit 3"
prop_checkSpuriousExec8 = verifyNot checkSpuriousExec "exec {origout}>&1- >tmp.log 2>&1; bar"
prop_checkSpuriousExec9 = verify checkSpuriousExec "for file in rc.d/*; do exec \"$file\"; done"
prop_checkSpuriousExec10 = verifyNot checkSpuriousExec "exec file; r=$?; printf >&2 'failed\n'; return $r"
prop_checkSpuriousExec11 = verifyNot checkSpuriousExec "exec file; :"
prop_checkSpuriousExec12 = verifyNot checkSpuriousExec "#!/bin/bash\nshopt -s execfail; exec foo; exec bar; echo 'Error'; exit 1;"
prop_checkSpuriousExec13 = verify checkSpuriousExec "#!/bin/dash\nshopt -s execfail; exec foo; exec bar; echo 'Error'; exit 1;"
checkSpuriousExec params t = when (not $ hasExecfail params) $ doLists t
  where
    doLists (T_Script _ _ cmds) = doList cmds False
    doLists (T_BraceGroup _ cmds) = doList cmds False
    doLists (T_WhileExpression _ _ cmds) = doList cmds True
    doLists (T_UntilExpression _ _ cmds) = doList cmds True
    doLists (T_ForIn _ _ _ cmds) = doList cmds True
    doLists (T_ForArithmetic _ _ _ _ cmds) = doList cmds True
    doLists (T_IfExpression _ thens elses) = do
        mapM_ (\(_, l) -> doList l False) thens
        doList elses False
    doLists _ = return ()

    stripCleanup = reverse . dropWhile cleanup . reverse
    cleanup (T_Pipeline _ _ [cmd]) =
        isCommandMatch cmd (`elem` [":", "echo", "exit", "printf", "return"])
        || isAssignment cmd
    cleanup _ = False

    doList = doList' . stripCleanup
    -- The second parameter is True if we are in a loop
    -- In that case we should emit the warning also if `exec' is the last statement
    doList' (current:t@(following:_)) False = do
        commentIfExec current
        doList t False
    doList' (current:tail) True = do
        commentIfExec current
        doList tail True
    doList' _ _ = return ()

    commentIfExec (T_Pipeline id _ [c]) = commentIfExec c
    commentIfExec (T_Redirecting _ _ (T_SimpleCommand id _ (cmd:additionalArg:_))) |
        getLiteralString cmd == Just "exec" =
            warn id 2093 "Remove \"exec \" if script should continue after this command."
    commentIfExec _ = return ()


prop_checkSpuriousExpansion1 = verify checkSpuriousExpansion "if $(true); then true; fi"
prop_checkSpuriousExpansion3 = verifyNot checkSpuriousExpansion "$(cmd) --flag1 --flag2"
prop_checkSpuriousExpansion4 = verify checkSpuriousExpansion "$((i++))"
checkSpuriousExpansion _ (T_SimpleCommand _ _ [T_NormalWord _ [word]]) = check word
  where
    check word = case word of
        T_DollarExpansion id _ ->
            warn id 2091 "Remove surrounding $() to avoid executing output (or use eval if intentional)."
        T_Backticked id _ ->
            warn id 2092 "Remove backticks to avoid executing output (or use eval if intentional)."
        T_DollarArithmetic id _ ->
            err id 2084 "Remove '$' or use '_=$((expr))' to avoid executing output."
        _ -> return ()
checkSpuriousExpansion _ _ = return ()


prop_checkDollarBrackets1 = verify checkDollarBrackets "echo $[1+2]"
prop_checkDollarBrackets2 = verifyNot checkDollarBrackets "echo $((1+2))"
checkDollarBrackets _ (T_DollarBracket id _) =
    style id 2007 "Use $((..)) instead of deprecated $[..]"
checkDollarBrackets _ _ = return ()

prop_checkSshHereDoc1 = verify checkSshHereDoc "ssh host << foo\necho $PATH\nfoo"
prop_checkSshHereDoc2 = verifyNot checkSshHereDoc "ssh host << 'foo'\necho $PATH\nfoo"
checkSshHereDoc _ (T_Redirecting _ redirs cmd)
        | cmd `isCommand` "ssh" =
    mapM_ checkHereDoc redirs
  where
    hasVariables = mkRegex "[`$]"
    checkHereDoc (T_FdRedirect _ _ (T_HereDoc id _ Unquoted token tokens))
        | not (all isConstant tokens) =
        warn id 2087 $ "Quote '" ++ (e4m token) ++ "' to make here document expansions happen on the server side rather than on the client."
    checkHereDoc _ = return ()
checkSshHereDoc _ _ = return ()

--- Subshell detection
prop_subshellAssignmentCheck = verifyTree     subshellAssignmentCheck "cat foo | while read bar; do a=$bar; done; echo \"$a\""
prop_subshellAssignmentCheck2 = verifyNotTree subshellAssignmentCheck "while read bar; do a=$bar; done < file; echo \"$a\""
prop_subshellAssignmentCheck3 = verifyTree    subshellAssignmentCheck "( A=foo; ); rm $A"
prop_subshellAssignmentCheck4 = verifyNotTree subshellAssignmentCheck "( A=foo; rm $A; )"
prop_subshellAssignmentCheck5 = verifyTree    subshellAssignmentCheck "cat foo | while read cow; do true; done; echo $cow;"
prop_subshellAssignmentCheck6 = verifyTree    subshellAssignmentCheck "( export lol=$(ls); ); echo $lol;"
prop_subshellAssignmentCheck6a = verifyTree    subshellAssignmentCheck "( typeset -a lol=a; ); echo $lol;"
prop_subshellAssignmentCheck7 = verifyTree    subshellAssignmentCheck "cmd | while read foo; do (( n++ )); done; echo \"$n lines\""
prop_subshellAssignmentCheck8 = verifyTree    subshellAssignmentCheck "n=3 & echo $((n++))"
prop_subshellAssignmentCheck9 = verifyTree    subshellAssignmentCheck "read n & n=foo$n"
prop_subshellAssignmentCheck10 = verifyTree    subshellAssignmentCheck "(( n <<= 3 )) & (( n |= 4 )) &"
prop_subshellAssignmentCheck11 = verifyTree subshellAssignmentCheck "cat /etc/passwd | while read line; do let n=n+1; done\necho $n"
prop_subshellAssignmentCheck12 = verifyTree subshellAssignmentCheck "cat /etc/passwd | while read line; do let ++n; done\necho $n"
prop_subshellAssignmentCheck13 = verifyTree subshellAssignmentCheck "#!/bin/bash\necho foo | read bar; echo $bar"
prop_subshellAssignmentCheck14 = verifyNotTree subshellAssignmentCheck "#!/bin/ksh93\necho foo | read bar; echo $bar"
prop_subshellAssignmentCheck15 = verifyNotTree subshellAssignmentCheck "#!/bin/ksh\ncat foo | while read bar; do a=$bar; done\necho \"$a\""
prop_subshellAssignmentCheck16 = verifyNotTree subshellAssignmentCheck "(set -e); echo $@"
prop_subshellAssignmentCheck17 = verifyNotTree subshellAssignmentCheck "foo=${ { bar=$(baz); } 2>&1; }; echo $foo $bar"
prop_subshellAssignmentCheck18 = verifyTree subshellAssignmentCheck "( exec {n}>&2; ); echo $n"
prop_subshellAssignmentCheck19 = verifyNotTree subshellAssignmentCheck "#!/bin/bash\nshopt -s lastpipe; echo a | read -r b; echo \"$b\""
prop_subshellAssignmentCheck20 = verifyTree subshellAssignmentCheck "@test 'foo' { a=1; }\n@test 'bar' { echo $a; }\n"
prop_subshellAssignmentCheck21 = verifyNotTree subshellAssignmentCheck "test1() { echo foo | if [[ $var ]]; then echo $var; fi; }; test2() { echo $var; }"
prop_subshellAssignmentCheck22 = verifyNotTree subshellAssignmentCheck "( [[ -n $foo || -z $bar ]] ); echo $foo $bar"
prop_subshellAssignmentCheck23 = verifyNotTree subshellAssignmentCheck "( export foo ); echo $foo"
prop_subshellAssignmentCheck24 = verifyNotTree subshellAssignmentCheck "( read -r a _ c <<< 'x y z'; ); echo $_"
prop_subshellAssignmentCheck25 = verifyNotTree subshellAssignmentCheck "( _=discard; ); echo $_"
prop_subshellAssignmentCheck26 = verifyNotTree subshellAssignmentCheck "( a=1; ); f() { echo $a; }"
prop_subshellAssignmentCheck27 = verifyNotTree subshellAssignmentCheck "#!/usr/bin/env bats\n@test 'foo' { run true; [ \"$status\" -eq 0 ]; }\nf() { run true; [ \"$status\" -eq 0 ]; }\n@test 'bar' { f; }"
prop_subshellAssignmentCheck28 = verifyTree subshellAssignmentCheck "f() { ( a=1; ); }; echo $a"
prop_subshellAssignmentCheck29 = verifyTree subshellAssignmentCheck "f() { ( a=1; ); echo $a; }"
prop_subshellAssignmentCheck30 = verifyNotTree subshellAssignmentCheck "( f() { a=1; }; ); echo $a"
prop_subshellAssignmentCheck31 = verifyNotTree subshellAssignmentCheck "#!/usr/bin/env bats\n@test 'foo' { export a=1; }\n@test 'bar' { export a=2; }"
prop_subshellAssignmentCheck32 = verifyNotTree subshellAssignmentCheck "( a=1; ); declare -x a=2; echo $a"
prop_subshellAssignmentCheck33 = verifyTree subshellAssignmentCheck "( a=1; ); export a+=2"
prop_subshellAssignmentCheck34 = verifyTree subshellAssignmentCheck "f() { cmd | while read x; do n=1; done; }; f; echo $n"
prop_subshellAssignmentCheck35 = verifyNotTree subshellAssignmentCheck "#!/usr/bin/env bats\n@test 'foo' { f() { a=1; }; }\n@test 'bar' { f; echo $a; }"
prop_subshellAssignmentCheck40 = verifyNotTree subshellAssignmentCheck "#!/usr/bin/env bats\n@test 'foo' { ( run true; ) & run true; echo $status; }"
prop_subshellAssignmentCheck41 = verifyTree subshellAssignmentCheck "( run true; ); echo $status"
prop_subshellAssignmentCheck42 = verifyNotTree subshellAssignmentCheck "#!/usr/bin/env bats\n@test 'foo' { run true | cat; }\n@test 'bar' { true; }"
prop_subshellAssignmentCheckZsh2 = verifyTree subshellAssignmentCheck "#!/bin/zsh\n( REPLY=x; ); print -r -- $REPLY"
prop_subshellAssignmentCheckZshReplyFunction = verifyNotTree subshellAssignmentCheck "#!/bin/zsh\n( REPLY=x; foo; ); bar; echo $REPLY"
prop_subshellAssignmentCheckZshReplyRefreshed = verifyNotTree subshellAssignmentCheck
    "#!/bin/zsh\n( REPLY=x; ); REPLY=y; print -r -- $REPLY"
prop_subshellAssignmentCheckZshReplyHarmless = verifyTree subshellAssignmentCheck
    "#!/bin/zsh\nREPLY=old; ( REPLY=x; ); :; y=1; print -r -- $REPLY"
prop_subshellAssignmentCheckZsh3 = verifyTree subshellAssignmentCheck "#!/bin/zsh\n( result=x; foo; ); bar; echo $result"
prop_subshellAssignmentCheckZsh = verifyNotTree subshellAssignmentCheck "#!/bin/zsh\nread -r line < /etc/hosts && echo got &\nwait\necho \"$line\""
subshellAssignmentCheck params t =
    let flow = variableFlow params
        check = findSubshelled mayBeSetBetween flow [(InSubshell "oops",[])] Map.empty
    in execWriter check
  where
    -- zsh: functions return their results in REPLY and reply, so a command in
    -- between may have set them again
    mayBeSetBetween str writeToken readToken =
        shellType params == Zsh && str `elem` ["REPLY", "reply"] && not (isNext writeToken readToken)
    isNext writeToken readToken = or
        [all isHarmless between
            | block <- NE.toList $ getPath (parentMap params) readToken
            , commands <- getCommandSequences block
            , x:rest <- tails commands
            , writeToken `isInside` x
            , (between, _:_) <- [break (readToken `isInside`) rest]]
    -- Assignments to other names, and builtins that don't set any
    isHarmless x =
        case x of
            T_Pipeline _ [] [T_Redirecting _ _ (T_SimpleCommand _ _ [])] -> True
            T_Pipeline _ [] [T_Redirecting _ _ (T_SimpleCommand _ _ (cmd:_))] -> fromMaybe False $ do
                name <- getLiteralString cmd
                return $ name `elem` [":", "true", "false", "echo", "print", "cd", "setopt", "unsetopt", "local", "typeset", "integer"]
                    && not (S.member name $ definedNames params)
            _ -> False
    isInside t x = any (\p -> getId p == getId x) $ getPath (parentMap params) t

data SubshellCheckScope =
    InSubshell String -- The reason for the subshell
    | InFunction (Map.Map String VariableState) -- Variable states outside the function


findSubshelled _ [] _ _ = return ()
findSubshelled ignore (Assignment x@(_, _, str, data_):rest) scopes@((kind,scope):restscope) deadVars =
    if isTrueAssignmentSource data_
    then findSubshelled ignore rest ((kind, x:scope):restscope) $ Map.insert str Alive deadVars
    else findSubshelled ignore rest scopes deadVars

findSubshelled ignore (Reference (_, readToken, str):rest) scopes deadVars = do
    unless (shouldIgnore str || isAssignedBy readToken) $ case Map.findWithDefault Alive str deadVars of
        Alive -> return ()
        Dead writeToken reason -> unless (ignore str writeToken readToken) $ do
                    info (getId writeToken) 2030 $ "Modification of " ++ str ++ " is local (to subshell caused by "++ reason ++")."
                    info (getId readToken) 2031 $ str ++ " was modified in a subshell. That change might be lost."
    findSubshelled ignore rest scopes deadVars
  where
    shouldIgnore str =
        str `elem` ["@", "*", "_", "IFS"]
    -- `export foo=bar` references foo, but does not read its old value
    isAssignedBy (T_Assignment _ Assign name _ _) = name == str
    isAssignedBy _ = False

findSubshelled ignore (StackScope (SubshellScope reason):rest) scopes deadVars =
    findSubshelled ignore rest ((InSubshell reason,[]):scopes) deadVars

-- A function body runs where the function is called, not where it is defined,
-- so subshells preceding the definition don't affect the variables it reads.
findSubshelled ignore (StackScope FunctionScope:rest) scopes deadVars =
    findSubshelled ignore rest ((InFunction deadVars,[]):scopes) Map.empty

findSubshelled ignore (StackScopeEnd:rest) ((InSubshell reason, scope):oldScopes) deadVars =
    findSubshelled ignore rest oldScopes $
        foldl (\m (_, token, var, _) ->
            Map.insert var (Dead token reason) m) deadVars scope

-- Likewise, assignments in a function body are not made where the function is
-- defined, so don't add them to the enclosing scope. Keep the effects of
-- subshells inside the function though.
findSubshelled ignore (StackScopeEnd:rest) ((InFunction outerVars, _):oldScopes) deadVars =
    findSubshelled ignore rest oldScopes $ Map.union deadVars outerVars


-- FIXME: This is a very strange way of doing it.
-- For each variable read/write, run a stateful function that emits
-- comments. The comments are collected and returned.
doVariableFlowAnalysis ::
    (Token -> Token -> String -> State t [v])
    -> (Token -> Token -> String -> DataType -> State t [v])
    -> t
    -> [StackData]
    -> [v]

doVariableFlowAnalysis readFunc writeFunc empty flow = evalState (
    foldM (\list x -> do { l <- doFlow x;  return $ l ++ list; }) [] flow
    ) empty
  where
    doFlow (Reference (base, token, name)) =
        readFunc base token name
    doFlow (Assignment (base, token, name, values)) =
        writeFunc base token name values
    doFlow _ = return []

-- Don't suggest quotes if this will instead be autocorrected
-- from $foo=bar to foo=bar. This is not pretty but ok.
quotesMayConflictWithSC2281 params t =
    case getPath (parentMap params) t of
        _ NE.:| T_NormalWord parentId (me:T_Literal _ ('=':_):_) : T_SimpleCommand _ _ (cmd:_) : _ ->
            (getId t) == (getId me) && (parentId == getId cmd)
        _ -> False

addDoubleQuotesAround params token = (surroundWith (getId token) params "\"")

prop_checkSpacefulnessCfg1 = verify checkSpacefulnessCfg "a='cow moo'; echo $a"
prop_checkSpacefulnessCfg2 = verifyNot checkSpacefulnessCfg "a='cow moo'; [[ $a ]]"
prop_checkSpacefulnessCfg3 = verifyNot checkSpacefulnessCfg "a='cow*.mp3'; echo \"$a\""
prop_checkSpacefulnessCfg4 = verify checkSpacefulnessCfg "for f in *.mp3; do echo $f; done"
prop_checkSpacefulnessCfg4a = verifyNot checkSpacefulnessCfg "foo=3; foo=$(echo $foo)"
prop_checkSpacefulnessCfg5 = verify checkSpacefulnessCfg "a='*'; b=$a; c=lol${b//foo/bar}; echo $c"
prop_checkSpacefulnessCfg6 = verify checkSpacefulnessCfg "a=foo$(lol); echo $a"
prop_checkSpacefulnessCfg7 = verify checkSpacefulnessCfg "a=foo\\ bar; rm $a"
prop_checkSpacefulnessCfg8 = verifyNot checkSpacefulnessCfg "a=foo\\ bar; a=foo; rm $a"
prop_checkSpacefulnessCfg10 = verify checkSpacefulnessCfg "rm $1"
prop_checkSpacefulnessCfg11 = verify checkSpacefulnessCfg "rm ${10//foo/bar}"
prop_checkSpacefulnessCfg12 = verifyNot checkSpacefulnessCfg "(( $1 + 3 ))"
prop_checkSpacefulnessCfg13 = verifyNot checkSpacefulnessCfg "if [[ $2 -gt 14 ]]; then true; fi"
prop_checkSpacefulnessCfg14 = verifyNot checkSpacefulnessCfg "foo=$3 env"
prop_checkSpacefulnessCfg15 = verifyNot checkSpacefulnessCfg "local foo=$1"
prop_checkSpacefulnessCfg16 = verifyNot checkSpacefulnessCfg "declare foo=$1"
prop_checkSpacefulnessCfg17 = verify checkSpacefulnessCfg "echo foo=$1"
prop_checkSpacefulnessCfg18 = verifyNot checkSpacefulnessCfg "$1 --flags"
prop_checkSpacefulnessCfg19 = verify checkSpacefulnessCfg "echo $PWD"
prop_checkSpacefulnessCfg20 = verifyNot checkSpacefulnessCfg "n+='foo bar'"
prop_checkSpacefulnessCfg21 = verifyNot checkSpacefulnessCfg "select foo in $bar; do true; done"
prop_checkSpacefulnessCfg22 = verifyNot checkSpacefulnessCfg "echo $\"$1\""
prop_checkSpacefulnessCfg23 = verifyNot checkSpacefulnessCfg "a=(1); echo ${a[@]}"
prop_checkSpacefulnessCfg24 = verify checkSpacefulnessCfg "a='a    b'; cat <<< $a"
prop_checkSpacefulnessCfg25 = verify checkSpacefulnessCfg "a='s/[0-9]//g'; sed $a"
prop_checkSpacefulnessCfg26 = verify checkSpacefulnessCfg "a='foo bar'; echo {1,2,$a}"
prop_checkSpacefulnessCfg27 = verifyNot checkSpacefulnessCfg "echo ${a:+'foo'}"
prop_checkSpacefulnessCfg28 = verifyNot checkSpacefulnessCfg "exec {n}>&1; echo $n"
prop_checkSpacefulnessCfg29 = verifyNot checkSpacefulnessCfg "n=$(stuff); exec {n}>&-;"
prop_checkSpacefulnessCfg30 = verify checkSpacefulnessCfg "file='foo bar'; echo foo > $file;"
prop_checkSpacefulnessCfg31 = verifyNot checkSpacefulnessCfg "echo \"`echo \\\"$1\\\"`\""
prop_checkSpacefulnessCfg32 = verifyNot checkSpacefulnessCfg "var=$1; [ -v var ]"
prop_checkSpacefulnessCfg33 = verify checkSpacefulnessCfg "for file; do echo $file; done"
prop_checkSpacefulnessCfg34 = verify checkSpacefulnessCfg "declare foo$n=$1"
prop_checkSpacefulnessCfg35 = verifyNot checkSpacefulnessCfg "echo ${1+\"$1\"}"
prop_checkSpacefulnessCfg36 = verifyNot checkSpacefulnessCfg "arg=$#; echo $arg"
prop_checkSpacefulnessCfg37 = verifyNot checkSpacefulnessCfg "@test 'status' {\n [ $status -eq 0 ]\n}"
prop_checkSpacefulnessCfg37v = verify checkVerboseSpacefulnessCfg "@test 'status' {\n [ $status -eq 0 ]\n}"
prop_checkSpacefulnessCfg38 = verify checkSpacefulnessCfg "a=; echo $a"
prop_checkSpacefulnessCfg39 = verifyNot checkSpacefulnessCfg "a=''\"\"''; b=x$a; echo $b"
prop_checkSpacefulnessCfg40 = verifyNot checkSpacefulnessCfg "a=$((x+1)); echo $a"
prop_checkSpacefulnessCfg41 = verifyNot checkSpacefulnessCfg "exec $1 --flags"
prop_checkSpacefulnessCfg42 = verifyNot checkSpacefulnessCfg "run $1 --flags"
prop_checkSpacefulnessCfg43 = verifyNot checkSpacefulnessCfg "$foo=42"
prop_checkSpacefulnessCfg44 = verify checkSpacefulnessCfg "#!/bin/sh\nexport var=$value"
prop_checkSpacefulnessCfg45 = verifyNot checkSpacefulnessCfg "wait -zzx -p foo; echo $foo"
prop_checkSpacefulnessCfg46 = verifyNot checkSpacefulnessCfg "x=0; (( x += 1 )); echo $x"
prop_checkSpacefulnessCfg47 = verifyNot checkSpacefulnessCfg "x=0; (( x-- )); echo $x"
prop_checkSpacefulnessCfg48 = verifyNot checkSpacefulnessCfg "x=0; (( ++x )); echo $x"
prop_checkSpacefulnessCfg49 = verifyNot checkSpacefulnessCfg "for i in 1 2 3; do echo $i; done"
prop_checkSpacefulnessCfg50 = verify checkSpacefulnessCfg "for i in 1 2 *; do echo $i; done"
prop_checkSpacefulnessCfg51 = verify checkSpacefulnessCfg "x='foo bar'; x && x=1; echo $x"
prop_checkSpacefulnessCfg52 = verifyNot checkSpacefulnessCfg "x=1; if f; then x='foo bar'; exit; fi; echo $x"
prop_checkSpacefulnessCfg53 = verifyNot checkSpacefulnessCfg "s=1; f() { local s='a b'; }; f; echo $s"
prop_checkSpacefulnessCfg54 = verifyNot checkSpacefulnessCfg "s='a b'; f() { s=1; }; f; echo $s"
prop_checkSpacefulnessCfg55 = verify checkSpacefulnessCfg "s='a b'; x && f() { s=1; }; f; echo $s"
prop_checkSpacefulnessCfg56 = verifyNot checkSpacefulnessCfg "s=1; cat <(s='a b'); echo $s"
prop_checkSpacefulnessCfg57 = verifyNot checkSpacefulnessCfg "declare -i s=0; s=$(f); echo $s"
prop_checkSpacefulnessCfg58 = verify checkSpacefulnessCfg "f() { declare -i s; }; f; s=$(var); echo $s"
prop_checkSpacefulnessCfg59 = verifyNot checkSpacefulnessCfg "f() { declare -gi s; }; f; s=$(var); echo $s"
prop_checkSpacefulnessCfg60 = verify checkSpacefulnessCfg "declare -i s; declare +i s; s=$(foo); echo $s"
prop_checkSpacefulnessCfg61 = verify checkSpacefulnessCfg "declare -x X; y=foo$X; echo $y;"
prop_checkSpacefulnessCfg62 = verifyNot checkSpacefulnessCfg "f() { declare -x X; y=foo$X; echo $y; }"
prop_checkSpacefulnessCfg63 = verify checkSpacefulnessCfg "f && declare -i s; s='x + y'; echo $s"
prop_checkSpacefulnessCfg64 = verifyNot checkSpacefulnessCfg "declare -i s; s='x + y'; x=$s; echo $x"
prop_checkSpacefulnessCfg65 = verifyNot checkSpacefulnessCfg "f() { s=$?; echo $s; }; f"
prop_checkSpacefulnessCfg66 = verifyNot checkSpacefulnessCfg "f() { s=$?; echo $s; }"
prop_checkSpacefulnessCfg67 = verifyNot checkSpacefulnessCfg "#!/bin/zsh\nx='a b *'; ls $x; : ${y:=*}"
prop_checkSpacefulnessCfg68 = verify checkSpacefulnessCfg "#!/bin/zsh\nsetopt shwordsplit\nx='a b'; ls $x"
prop_checkSpacefulnessCfg69 = verify checkSpacefulnessCfg "#!/bin/zsh\nemulate -L sh\nx='a b'; ls $x"
prop_checkSpacefulnessCfg70 = verify checkSpacefulnessCfg "#!/bin/bash\ninteger n; n=$(cmd); echo $n"
prop_checkSpacefulnessCfg71 = verifyCodes checkSpacefulnessCfg [2068] "#!/bin/zsh\nsetopt shwordsplit\nf() { local list=($(cmd)); g $list; }"
prop_checkSpacefulnessCfg72 = verifyCodes checkSpacefulnessCfg [2086] "#!/bin/zsh\nsetopt shwordsplit ksharrays\nlist=($(cmd)); g $list"
prop_checkSpacefulnessCfg73 = verifyCodes checkSpacefulnessCfg [2086] "#!/bin/zsh\nsetopt shwordsplit\nlist=($(cmd)); g ${list[1]}"
prop_checkSpacefulnessCfg74 = verifyCodes checkSpacefulnessCfg [2068] "#!/bin/zsh\nsetopt shwordsplit\ng $path"
prop_checkSpacefulnessCfg75 = verifyCodes checkSpacefulnessCfg [2086]
    "#!/bin/zsh\nsetopt shwordsplit\nf() { setopt localoptions ksharrays; local list=($(cmd)); g $list; }"
prop_checkSpacefulnessCfg76 = verifyCodes checkSpacefulnessCfg [2068] "#!/bin/zsh\nsetopt globsubst\nlist=($(cmd)); g $list"
prop_checkSpacefulnessCfg77 = verifyNot checkVerboseSpacefulnessCfg "#!/bin/zsh\nsetopt shwordsplit\nlist=(a b); g $list"
prop_checkSpacefulnessCfg78 = verifyNot checkSpacefulnessCfg
    "#!/bin/zsh\nsetopt shwordsplit\nlist=($(cmd)); [[ -n $list ]]; x=$list; $list arg"
prop_checkSpacefulnessCfg79 = verifyNot checkSpacefulnessCfg "#!/bin/zsh\nlist=($(cmd)); g $list"

prop_checkSpacefulnessCfgZshMixedScope = verifyCodes checkSpacefulnessCfg [2086]
    "#!/bin/zsh\nsetopt shwordsplit\nf() { local list=(a b); }; g() { local list=$(cmd); print $list; }"
prop_checkSpacefulnessCfgZshMixedScopeStyle = verifyCodes checkVerboseSpacefulnessCfg [2248]
    "#!/bin/zsh\nsetopt shwordsplit\nf() { local list=(a b); }; g() { list=clean; print $list; }"
prop_checkSpacefulnessCfgZshRecentArray = verifyCodes checkSpacefulnessCfg [2068]
    "#!/bin/zsh\nsetopt shwordsplit\nf() { local list=($(cmd)); local other=ok; local out=\"$(g $list)\"; }"
prop_checkSpacefulnessCfgZshCallerKshArrays = verifyCodes checkSpacefulnessCfg [2086]
    "#!/bin/zsh\nsetopt shwordsplit\nf() { setopt localoptions ksharrays; g; }\ng() { local list=($(cmd)); print $list; }\nf"
prop_checkSpacefulnessCfgZshReset = verifyCodes checkSpacefulnessCfg [2086]
    "#!/bin/zsh\nsetopt shwordsplit\nf() { emulate -L zsh; local list=($(cmd)); g $list; }"

checkSpacefulnessCfg = checkSpacefulnessCfg' True
checkVerboseSpacefulnessCfg = checkSpacefulnessCfg' False

checkSpacefulnessCfg' :: Bool -> (Parameters -> Token -> Writer [TokenComment] ())
-- zsh doesn't split or glob unquoted parameter expansions
checkSpacefulnessCfg' _ params _ | isNativeZsh params = return ()
checkSpacefulnessCfg' dirtyPass params token@(T_DollarBraced id _ list) =
    when (needsQuoting && (dirtyPass == not isClean)) $
        unless (name `elem` specialVariablesWithoutSpaces || quotesMayConflictWithSC2281 params token) $
            if dirtyPass
            then
                if isZshWholeArray bracedString
                then
                    err id 2068 $ "Double quote array expansions to avoid re-splitting elements: \"${"
                        ++ bracedString ++ "[@]}\" (\"$" ++ bracedString ++ "\" would join them)."
                else if isDefaultAssignment (parentMap params) token
                then
                    info (getId token) 2223
                             "This default assignment may cause DoS due to globbing. Quote it."
                else if mightBeZshWholeArray
                then
                    info id 2086 uncertainArrayMessage
                else
                    infoWithFix id 2086 "Double quote to prevent globbing and word splitting." $
                        addDoubleQuotesAround params token
            else
                -- "$array" would join a whole zsh array.
                unless (isZshWholeArray bracedString) $
                    if mightBeZshWholeArray
                    then style id 2248 uncertainArrayMessage
                    else styleWithFix id 2248 "Prefer double quoting even when variables don't contain special characters." $
                        addDoubleQuotesAround params token

  where
    bracedString = concat $ oversimplify list
    name = getBracedReference bracedString
    parents = parentMap params
    needsQuoting =
              not (isArrayExpansion token) -- There's another warning for this
              -- zsh: quotes don't stop $=x or ${(s: :)x} from splitting
              && not (shellType params == Zsh && isZshExplicitSplitOrGlob bracedString)
              && not (isCountingReference token)
              && not (isQuoteFree (shellType params) parents token)
              && not (isQuotedAlternativeReference token)
              && not (usedAsCommandName parents token)

    isClean = fromMaybe False $ do
        cfga <- cfgAnalysis params
        state <- CF.getIncomingState cfga id
        value <- CF.variableInScope state name
        return $ isCleanState value

    isCleanState state =
        (all (S.member CFVPInteger) $ CF.variableProperties state)
        || CF.spaceStatus (CF.variableValue state) == CF.SpaceStatusClean

    -- A write in another scope does not establish the current parameter type.
    isZshWholeArray s = wholeArrayOptions && s == name && case recentKind of
        Just True -> True
        Nothing -> name `elem` zshArrayVariables && Map.notMember name (zshAssignmentSites params)
        _ -> False
    wholeArrayOptions = shellType params == Zsh && not (hasZshKshArrays params)
        && not expansionOptionsMayChange
    expansionOptionsMayChange = zshMayChangeExpansionAt params token || zshSetsLocallyAt params "ksharrays" token
    mightBeZshWholeArray = shellType params == Zsh
        && (not (hasZshKshArrays params) || expansionOptionsMayChange)
        && bracedString == name && recentKind /= Just False
        && (S.member name (zshArrayAssignments params) || name `elem` zshArrayVariables)
    recentKind
        | isVariableName name && Map.member name (zshAssignmentSites params) =
            zshRecentArrayType params token name
        | otherwise = Nothing
    uncertainArrayMessage = "Quote this expansion. Use \"$" ++ name ++ "\" for a scalar or single element, or \"${"
        ++ name ++ "[@]}\" to preserve a whole array."

    isDefaultAssignment parents token =
        let modifier = getBracedModifier bracedString in
            any (`isPrefixOf` modifier) ["=", ":="]
            && isParamTo parents ":" token

checkSpacefulnessCfg' _ _ _ = return ()

-- Inspect a bounded straight-line predecessor chain. A dynamic command can
-- change a local parameter through zsh's dynamic scoping.
zshRecentArrayType :: Parameters -> Token -> String -> Maybe Bool
zshRecentArrayType params token name = do
    let path = dropWhile (not . isPipeline) $ takeWhile (not . isFunctionOrAnonymous) $
            NE.toList (getPath (parentMap params) token)
    statement <- listToMaybe path
    before <- case predecessor statement of
        Just earlier -> Just earlier
        Nothing -> case path of
            _ : T_DollarExpansion _ [only] : outer | getId only == getId statement ->
                find isPipeline outer >>= predecessor
            _ -> Nothing
    inspect (4 :: Int) before
  where
    predecessor statement = Map.lookup (getId statement) (zshPriorStatements params)
    isPipeline T_Pipeline {} = True
    isPipeline _ = False

    inspect 0 _ = Nothing
    inspect remaining statement = do
        T_Pipeline _ [] [T_Redirecting _ [] cmd@(T_SimpleCommand _ bindings argv)] <- return statement
        let local = case argv of
                word : args -> getLiteralString word == Just "local" && null bindings
                    && all (\arg -> not (isFlag arg) || getLiteralString arg `elem` map Just ["-a", "-A", "--"]) args
                [] -> False
        guard $ local || null argv
        case find (\(_, _, written, _) -> written == name) (getZshModifiedVariables cmd) of
            Just (_, T_Assignment _ Assign _ [] (T_Array {}), _, DataArray _) -> Just True
            Just (_, T_Assignment _ Assign _ [] _, _, DataString _) | local -> Just False
            Just (_, _, _, DataArray _) | local -> Just True
            Just _ -> Nothing
            Nothing -> do
                guard $ all literalBinding (bindings ++ drop 1 argv)
                predecessor statement >>= inspect (remaining - 1)

    literalBinding (T_Assignment _ Assign _ [] value) = isJust $ getLiteralString value
    literalBinding word = isJust $ getLiteralString word


prop_checkZshEmptyTestOperands1 =
    verify checkZshEmptyTestOperands "#!/bin/zsh\n[ $a != $b ]"
prop_checkZshEmptyTestOperands2 =
    all (verify checkZshEmptyTestOperands . ("#!/bin/zsh\n" ++)) [
        "[ -n $x ]",
        "[ -f $file ]",
        "[ ! -f $file ]",
        "[ x = x -a $a = y ]",
        "x=$(cmd); [ $x = y ]",
        "[ ${x-} = y ]",
        "x=; [ ${x-word} = word ]",
        "[ ${x:+word} = word ]",
        "[ ${x:-$fallback} = y ]",
        "[ ${x:=\"\"} = y ]",
        "x=abc; [ ${x#abc} = y ]",
        "if f; then x=1; else x=; fi; [ $x = 1 ]",
        "x=$a/literal; if f; then x=; fi; [ $x = y ]",
        "typeset -E n; typeset +E n; n=; [ $n = y ]",
        "for dir in \"$directories\"; do [ -d $dir ]; done",
        "for dir in '' $directories; do [ -d $dir ]; done"
    ]
prop_checkZshEmptyTestOperands3 =
    all (verifyNot checkZshEmptyTestOperands . ("#!/bin/zsh\n" ++)) [
        "[ \"$a\" != \"$b\" ]",
        "[ x$a = x ]",
        "[[ $a != $b ]]",
        "[ $#x -gt 0 ]",
        "[ ${#x} -gt 0 ]",
        "[ $? -eq 0 ]",
        "[ $# -eq 0 ]",
        "[ $$ -gt 0 ]",
        "[ $a ]",
        "[ -z $x ]"
    ]
prop_checkZshEmptyTestOperands4 =
    all (verifyNot checkZshEmptyTestOperands . ("#!/bin/zsh\n" ++)) [
        "[ ${x:-none} = none ]",
        "[ ${x:='none'} = none ]",
        "[ ${x:?$why} = y ]"
    ]
prop_checkZshEmptyTestOperands5 =
    all (verifyNot checkZshEmptyTestOperands . ("#!/bin/zsh\n" ++)) [
        "a=1; [ $a = 1 ]",
        "a='some text'; [ $a = x ]",
        "x=$a/literal; [ $x = y ]",
        "local file=$root\"/Contents/version.plist\"; [ -f $file ]",
        "if f; then x=$a/one; else x=$b/two; fi; [ $x = y ]",
        "integer n; [ $n -eq 0 ]",
        "typeset -i n; [ $n -eq 0 ]",
        "float n; [ $n = x ]",
        "typeset -F n; [ $n = x ]",
        "float n; x=$n; [ $x = y ]",
        "for dir in $directories; do [ -d $dir ]; done"
    ]
prop_checkZshEmptyTestOperands6 =
    all (verifyNot checkZshEmptyTestOperands) [
        "[ $a != $b ]",
        "#!/bin/zsh\nsetopt shwordsplit\n[ $a != $b ]",
        "#!/bin/zsh\nemulate sh\n[ $a != $b ]",
        "#!/bin/zsh\n# shellcheck disable=SC2086\n[ $a != $b ]"
    ]
prop_checkZshEmptyTestOperands7 =
    verifyTreeFix (runNodeAnalysis checkZshEmptyTestOperands)
        "#!/bin/zsh\n[ $a != $b ]"
        "#!/bin/zsh\n[ \"$a\" != \"$b\" ]"
prop_checkZshEmptyTestOperands8 =
    all (verifyNot checkZshEmptyTestOperands . ("#!/bin/zsh\n" ++)) [
        "if [ $(cmd) = x ]; then :; fi",
        "[ x = `cmd` ]",
        "[ $(echo $line | wc -l) -eq 1 ]"
    ]
prop_checkZshEmptyTestOperands9 =
    all (verifyNot checkZshEmptyTestOperands . specialTest) [
        "UID", "EUID", "GID", "EGID", "PPID", "CURRENT"
    ]
  where
    specialTest name = "#!/bin/zsh\n[ $" ++ name ++ " -eq 0 ]"
prop_checkZshEmptyTestOperands10 =
    verifyNot checkZshEmptyTestOperands "#!/bin/zsh\nbuiltin float n; [ $n = 0 ]"

checkZshEmptyTestOperands :: Parameters -> Token -> Writer [TokenComment] ()
checkZshEmptyTestOperands params (T_Condition _ SingleBracket _ condition)
    | isNativeZsh params = checkCondition condition
  where
    checkCondition t = case t of
        TC_Binary _ _ _ lhs rhs -> checkOperand lhs >> checkOperand rhs
        TC_Unary _ _ "!" inner -> checkCondition inner
        TC_Unary _ _ op operand | op /= "-z" -> checkOperand operand
        TC_Group _ _ inner -> checkCondition inner
        TC_And _ _ _ lhs rhs -> checkCondition lhs >> checkCondition rhs
        TC_Or _ _ _ lhs rhs -> checkCondition lhs >> checkCondition rhs
        _ -> return ()

    checkOperand (T_NormalWord _ [part@(T_DollarBraced _ _ body)])
        | parameterMayBeEmpty part body = report part
    checkOperand _ = return ()

    parameterMayBeEmpty part body
        | isCountingReference part = False
        | ":?" `isPrefixOf` getBracedModifier (concat $ oversimplify body) = False
        | hasNonEmptyDefault body = False
        | Just name <- getUnmodifiedParameterExpansion part =
            name `notElem` (["?", "#", "$"] ++ zshIntegerParameters)
            && not (knownNonEmpty (getId part) name)
        | otherwise = True

    hasNonEmptyDefault body
        | Just text <- getLiteralString body
        , ':' : op : (_:_) <- getBracedModifier text = op `elem` "-="
        | otherwise = False

    -- Modifiers can erase a non-empty value, so only look up plain references.
    knownNonEmpty id name = fromMaybe False $ do
        guard $ isVariableName name
        cfga <- cfgAnalysis params
        state <- CF.getIncomingState cfga id
        variable <- CF.variableInScope state name
        return $ CF.variableIsDefinitelyNonEmpty variable

    report part =
        infoWithFix (getId part) 2086
            "In zsh, an empty unquoted expansion disappears from [ ]. Double quote it to keep the operand." $
            addDoubleQuotesAround params part
checkZshEmptyTestOperands _ _ = return ()


prop_CheckVariableBraces1 = verify checkVariableBraces "a='123'; echo $a"
prop_CheckVariableBraces2 = verifyNot checkVariableBraces "a='123'; echo ${a}"
prop_CheckVariableBraces3 = verifyNot checkVariableBraces "#shellcheck disable=SC2016\necho '$a'"
prop_CheckVariableBraces4 = verifyNot checkVariableBraces "echo $* $1"
prop_CheckVariableBraces5 = verifyNot checkVariableBraces "$foo=42"
checkVariableBraces params t@(T_DollarBraced id False l)
    | name `notElem` unbracedVariables && not (quotesMayConflictWithSC2281 params t) =
        styleWithFix id 2250
            "Prefer putting braces around variable references even when not strictly required."
            (fixFor t)
  where
    name = getBracedReference $ concat $ oversimplify l
    fixFor token = fixWith [replaceStart (getId token) params 1 "${"
                           ,replaceEnd (getId token) params 0 "}"]
checkVariableBraces _ _ = return ()

prop_checkQuotesInLiterals1 = verifyTree checkQuotesInLiterals "param='--foo=\"bar\"'; app $param"
prop_checkQuotesInLiterals1a = verifyTree checkQuotesInLiterals "param=\"--foo='lolbar'\"; app $param"
prop_checkQuotesInLiterals2 = verifyNotTree checkQuotesInLiterals "param='--foo=\"bar\"'; app \"$param\""
prop_checkQuotesInLiterals3 =verifyNotTree checkQuotesInLiterals "param=('--foo='); app \"${param[@]}\""
prop_checkQuotesInLiterals4 = verifyNotTree checkQuotesInLiterals "param=\"don't bother with this one\"; app $param"
prop_checkQuotesInLiterals5 = verifyNotTree checkQuotesInLiterals "param=\"--foo='lolbar'\"; eval app $param"
prop_checkQuotesInLiterals6 = verifyTree checkQuotesInLiterals "param='my\\ file'; cmd=\"rm $param\"; $cmd"
prop_checkQuotesInLiterals6a = verifyNotTree checkQuotesInLiterals "param='my\\ file'; cmd=\"rm ${#param}\"; $cmd"
prop_checkQuotesInLiterals7 = verifyTree checkQuotesInLiterals "param='my\\ file'; rm $param"
prop_checkQuotesInLiterals8 = verifyTree checkQuotesInLiterals "param=\"/foo/'bar baz'/etc\"; rm $param"
prop_checkQuotesInLiterals9 = verifyNotTree checkQuotesInLiterals "param=\"/foo/'bar baz'/etc\"; rm ${#param}"
prop_checkQuotesInLiteralsZsh1 = verifyTree checkQuotesInLiterals "#!/bin/zsh\nopen='start \"\"'; ${=open} foo"
prop_checkQuotesInLiteralsZsh2 = verifyNotTree checkQuotesInLiterals "#!/bin/zsh\nexpr='{ print \"$1\" }'; awk $expr; foo ${(q)expr}"
prop_checkQuotesInLiteralsZsh3 = verifyTree checkQuotesInLiterals "#!/bin/zsh\nsetopt sh_word_split\nopen='start \"\"'; $open foo"
prop_checkQuotesInLiteralsZshWords = verifyNotTree checkQuotesInLiterals "#!/bin/zsh\ncmd=\"stat -c '%Z'\"\nt=${$(${(z)cmd} file):Q}"
prop_checkQuotesInLiteralsZshSplitOnly = verifyTree checkQuotesInLiterals "#!/bin/zsh\ncmd=\"stat -c '%Z'\"\n${=cmd} file"
prop_checkQuotesInLiteralsZshWordsAsData = all (verifyTree checkQuotesInLiterals) [
    "#!/bin/zsh\ncmd=\"stat -c '%Z'\"\napp ${(z)cmd}",
    "#!/bin/zsh\ncmd=\"test -f 'a b'\"\n${(z)cmd}",
    "#!/bin/zsh\ncmd=\"test -f 'a b'\"\nt=${$(${(z)cmd}):Q}"]
prop_checkQuotesInLiteralsZshNestedUnquote = verifyNotTree checkQuotesInLiterals
    "#!/bin/zsh\ncmd=\"stat -c '%Z'\"\napp ${(@Q)${(z)cmd}}"
prop_checkQuotesInLiteralsZshStatOutputBoundaries = all (verifyCodesTree checkQuotesInLiterals [2089,2090] . script)
    [ "t=${unset_value:-$(${(z)cmd} file):Q}"
    , "t=${$(${(z)cmd} file):-fallback:Q}"
    , "t=${$(${(z)cmd} file; print done):Q}"
    , "t=${$(${(z)cmd} file | cat):Q}"
    , "t=${$(print -r -- \"$(${(z)cmd} file)\"):Q}"
    ]
  where script body = "#!/bin/zsh\ncmd=\"stat -c '%Z'\"\n" ++ body
prop_checkQuotesInLiteralsZshStatDirectModifier = verifyNotTree checkQuotesInLiterals
    "#!/bin/zsh\ncmd=\"/usr/bin/stat -f '%c'\"\nt=\"${$(${(z)cmd} file):Q}\""
checkQuotesInLiterals params t =
    doVariableFlowAnalysis readF writeF Map.empty (variableFlow params)
  where
    getQuotes name = gets (Map.lookup name)
    setQuotes name ref = modify $ Map.insert name ref
    deleteQuotes = modify . Map.delete
    parents = parentMap params
    quoteRegex = mkRegex "\"|([/= ]|^)'|'( |$)|\\\\ "
    containsQuotes s = s `matches` quoteRegex

    writeF _ _ name (DataString (SourceFrom values)) = do
        quoteMap <- get
        let quotedVars = msum $ map (forToken quoteMap) values
        case quotedVars of
            Nothing -> deleteQuotes name
            Just x -> setQuotes name x
        return []
    writeF _ _ _ _ = return []

    forToken map (T_DollarBraced id _ t) =
        -- skip getBracedReference here to avoid false positives on PE
        Map.lookup (concat . oversimplify $ t) map
    forToken quoteMap (T_DoubleQuoted id tokens) =
        msum $ map (forToken quoteMap) tokens
    forToken quoteMap (T_NormalWord id tokens) =
        msum $ map (forToken quoteMap) tokens
    forToken _ t =
        if containsQuotes (concat $ oversimplify t)
        then return $ getId t
        else Nothing

    squashesQuotes t =
        case t of
            T_DollarBraced id _ l -> "#" `isPrefixOf` concat (oversimplify l)
            _ -> False

    -- zsh only splits ${=x}, and quotes the result of ${(q)x}
    isUnsplitInZsh t = isNativeZsh params &&
        case t of
            T_DollarBraced _ _ l -> not . hasZshSplittingFlag . concat $ oversimplify l
            _ -> True

    -- (z) preserves quote bytes. Nested Q removes them after splitting.
    -- The stat idiom deliberately keeps quotes in the format and removes
    -- them from the timestamp that stat prints.
    isZshWordParsed assignment t = shellType params == Zsh && fromMaybe False (do
        T_DollarBraced _ True body <- return t
        name <- stripPrefix "(z)" =<< getLiteralString body
        guard $ isVariableName name
        return $ unquotesWords t || unquotesStat assignment t)
    unquotesWords t = case NE.tail $ getPath parents t of
        T_NormalWord _ [T_Literal _ flags, _] : T_DollarBraced _ True _ : _ ->
            flags `elem` ["(Q)", "(@Q)", "(Q@)"]
        _ -> False
    unquotesStat assignment t = fromMaybe False $ do
        piece <- Map.lookup assignment (idMap params)
        [stat, option, format] <- words <$> getLiteralString piece
        guard $ (stat, option, format) `elem`
            [("stat", "-c", "'%Z'"), ("stat", "-f", "'%c'"), ("/usr/bin/stat", "-f", "'%c'")]
            && S.notMember "stat" (definedNames params) && "stat" `notElem` zshOtherFunctionNames params
        word@(T_NormalWord _ [_]) : T_SimpleCommand _ [] [command, _] : rest <-
                return $ NE.tail $ getPath parents t
        -- Unwrap the single command, then match its output as the sole
        -- operand of :Q. A colon is a separate token in a braced body.
        output@(T_DollarExpansion _ [_]) : T_NormalWord _ (operand:modifier) :
            T_DollarBraced _ True _ : _ <- return $ dropWhile isPlainLink rest
        return $ getId word == getId command && getId operand == getId output
            && (concat <$> mapM modifierPart modifier) == Just ":Q"
    isPlainLink x = case x of
        T_Redirecting _ [] _ -> True
        T_Pipeline _ [] [_] -> True
        T_Annotation {} -> True
        _ -> False
    modifierPart (T_Literal _ text) = Just text
    modifierPart (T_ParamSubSpecialChar _ text) = Just text
    modifierPart _ = Nothing

    readF _ expr name = do
        assignment <- getQuotes name
        return $ case assignment of
          Just j
              | not (isParamTo parents "eval" expr)
              && not (isQuoteFree (shellType params) parents expr)
              && not (squashesQuotes expr)
              && not (isUnsplitInZsh expr)
              && not (isZshWordParsed j expr)
              -> [
                  makeComment WarningC j 2089 $
                      "Quotes/backslashes will be treated literally. " ++ suggestion,
                  makeComment WarningC (getId expr) 2090
                      "Quotes/backslashes in this variable will not be respected."
                ]
          _ -> []
    suggestion =
        if supportsArrays (shellType params)
        then "Use an array."
        else "Rewrite using set/\"$@\" or functions."


prop_checkFunctionsUsedExternally1 =
  verifyTree checkFunctionsUsedExternally "foo() { :; }; sudo foo"
prop_checkFunctionsUsedExternally2 =
  verifyTree checkFunctionsUsedExternally "alias f='a'; xargs -0 f"
prop_checkFunctionsUsedExternally2b =
  verifyNotTree checkFunctionsUsedExternally "alias f='a'; find . -type f"
prop_checkFunctionsUsedExternally2c =
  verifyTree checkFunctionsUsedExternally "alias f='a'; find . -type f -exec f {} +"
prop_checkFunctionsUsedExternally3 =
  verifyNotTree checkFunctionsUsedExternally "f() { :; }; echo f"
prop_checkFunctionsUsedExternally4 =
  verifyNotTree checkFunctionsUsedExternally "foo() { :; }; run0 \"foo\""
prop_checkFunctionsUsedExternally5 =
  verifyTree checkFunctionsUsedExternally "foo() { :; }; ssh host foo"
prop_checkFunctionsUsedExternally6 =
  verifyNotTree checkFunctionsUsedExternally "foo() { :; }; ssh host echo foo"
prop_checkFunctionsUsedExternally7 =
  verifyNotTree checkFunctionsUsedExternally "install() { :; }; sudo apt-get install foo"
prop_checkFunctionsUsedExternally8 =
  verifyTree checkFunctionsUsedExternally "foo() { :; }; command sudo foo"
prop_checkFunctionsUsedExternally9 =
  verifyTree checkFunctionsUsedExternally "foo() { :; }; exec -c doas foo"
prop_checkFunctionsUsedExternally10 =
  verifyTree checkFunctionsUsedExternally "foo() { :; }; timeout -p 10 foo"
checkFunctionsUsedExternally params t =
    runNodeAnalysis checkCommand params t
  where
    checkCommand _ t@(T_SimpleCommand _ _ argv) =
        case getCommandNameAndToken False t of
            (Just str, t) -> do
                let name = basename str
                let args = skipOver t argv
                let argStrings = map (\x -> (onlyLiteralString x, x)) args
                let candidates = getPotentialCommands name argStrings
                mapM_ (checkArg name (getId t)) candidates
            _ -> return ()
    checkCommand _ _ = return ()

    skipOver t list = drop 1 $ dropWhile (\c -> getId c /= id) $ list
      where id = getId t

    -- Try to pick out the argument[s] that may be commands
    getPotentialCommands name argAndString =
        case name of
            "chroot" -> firstNonFlag
            "screen" -> firstNonFlag
            "sudo" -> firstNonFlag
            "doas" -> firstNonFlag
            "run0" -> firstNonFlag
            "xargs" -> firstNonFlag
            "tmux" -> firstNonFlag
            "timeout" -> take 1 $ drop 1 $ dropFlags argAndString
            "ssh" -> take 1 $ drop 1 $ dropFlags argAndString
            "find" -> take 1 $ drop 1 $
                dropWhile (\x -> fst x `notElem` findExecFlags) argAndString
            _ -> []
      where
        firstNonFlag = take 1 $ dropFlags argAndString
        findExecFlags = ["-exec", "-execdir", "-ok", "-okdir"]
        dropFlags = dropWhile (\x -> "-" `isPrefixOf` fst x)

    functionsAndAliases = Map.union (functions t) (aliases t)

    patternContext id =
        case posLine . fst <$> Map.lookup id (tokenPositions params) of
          Just l -> " on line " <> show l <> "."
          _      -> "."

    checkArg cmd cmdId (_, arg) = sequence_ $ do
        literalArg <- getUnquotedLiteral arg  -- only consider unquoted literals
        definitionId <- Map.lookup literalArg functionsAndAliases
        return $ do
            warn (getId arg) 2033
              "Shell functions can't be passed to external commands. Use separate script or sh -c."
            info definitionId 2032 $
              "This function can't be invoked via " ++ cmd ++ patternContext cmdId

prop_checkUnusedZsh1 = verifyNotTree checkUnusedAssignments "#!/bin/zsh\nPROMPT='%~ '; BUFFER=x; local match mbegin mend; TMPPREFIX=/tmp/x"
prop_checkUnusedZsh2 = verifyNotTree checkUnusedAssignments "#!/bin/zsh\nbranch=x; RPROMPT='$branch'"
prop_checkUnusedZshPromptPiece = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nsetopt promptsubst\nsmiley=x\nmain='${smiley} >'\nPROMPT=$(printf '%s' \"$main\")"
prop_checkUnusedZshPromptPieceIf = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nsetopt promptsubst\np=x\nif true; then left='[${p}]'; else left='${p} >'; fi\nPROMPT=\"$left \""
prop_checkUnusedZshPromptPieceEcho = verifyTree checkUnusedAssignments
    "#!/bin/zsh\nsmiley=x\nmain='${smiley} >'\necho \"$main\""
prop_checkUnusedZshPromptPieceWidth = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nsetopt promptsubst\nsmiley=x\nleft='${smiley} >'\nPROMPT=$(printf '%*s\\r%s' \"(( $COLUMNS ))\" \"$right\" \"$left\")"
prop_checkUnusedZshPromptPieceFar = verifyNotTree checkUnusedAssignments $
    "#!/bin/zsh\nsetopt promptsubst\nsmiley=x\nmain='${smiley} >'\n" ++ concat (replicate 20 ": x\n") ++ "PROMPT=\"$main\""
prop_checkUnusedZshPromptPiecePrintfWidths = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nsetopt promptsubst\nsmiley=x\nmain='${smiley} >'\nPROMPT=$(printf '%-20s%05s' \"$main\" \"$main\")"
prop_checkUnusedZshPromptPieceWidthOnly = verifyCodesTree checkUnusedAssignments [2034]
    "#!/bin/zsh\nsetopt promptsubst\nsmiley=x\nmain='${smiley} >'\nPROMPT=$(printf '%*s' \"$main\" literal)"
prop_checkUnusedZshPromptPieceWidthRepeats = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nsetopt promptsubst\nsmiley=x\nmain='${smiley} >'\nPROMPT=$(printf '%*s' 4 \"$main\" 8 \"$main\")"
prop_checkUnusedZshPromptPieceWidthArray = verifyCodesTree checkUnusedAssignments [2034]
    "#!/bin/zsh\nsetopt promptsubst\nsmiley=x\nmain='${smiley} >'\nwidth_and_text=(4 plain)\nPROMPT=$(printf '%*s' \"${width_and_text[@]}\" \"$main\")"
prop_checkUnusedZshPromptPieceInvalidFormat = all (verifyCodesTree checkUnusedAssignments [2034] . script) ["%.1s", "%2-s"]
  where
    script fmt = "#!/bin/zsh\nsetopt promptsubst\nsmiley=x\nmain='${smiley} >'\nPROMPT=$(printf '" ++ fmt ++ "' \"$main\")"
prop_checkUnusedZshPromptPieceEscapedCopy = all (verifyCodesTree checkUnusedAssignments [2034] . script) [
    "'\\'\"$main\"",
    "$(printf '%s%3s' '\\' \"$main\")"]
  where
    script value = "#!/bin/zsh\nsetopt promptsubst\nsmiley=x\nmain='${smiley} >'\nPROMPT=" ++ value
prop_checkUnusedZshPromptPieceJoinedName = verifyCodesTree checkUnusedAssignments [2034]
    "#!/bin/zsh\nsetopt promptsubst\nsmiley=x\nmain='$smiley'\nPROMPT=$(printf '%1sX' \"$main\")"
prop_checkUnusedZshPromptPieceFarOpaqueWrite = all (verifyCodesTree checkUnusedAssignments [2034] . script) [
    "eval 'main=plain'\nPROMPT=\"$main\"",
    "dest=main\nread -r \"$dest\" <<< plain\nPROMPT=\"$main\"",
    "PROMPT=\"$main\"\neval 'PS1=plain'"]
  where
    script tail = "#!/bin/zsh\nsetopt promptsubst\nsmiley=x\nmain='${smiley} >'\n"
        ++ concat (replicate 20 ": x\n") ++ tail
prop_checkUnusedZshPromptPieceTwice = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nsetopt promptsubst\nsmiley=x\nmain='${smiley} >'\nprint -r -- \"$main\"\nPS1=\"$main\""
prop_checkUnusedZshPromptPiecePrecmd = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nsetopt promptsubst\nsmiley=x\nprecmd() { local piece='${smiley} >'; RPROMPT=\"$piece\"; }"
prop_checkUnusedZshPromptPieceOptionOff = all (verifyCodesTree checkUnusedAssignments [2034]) [
    "#!/bin/zsh\nsmiley=x; main='${smiley} >'; PROMPT=$main",
    "#!/bin/zsh\nsetopt promptsubst; smiley=x; main='${smiley} >'; PROMPT=$main; unsetopt prompt_subst",
    "#!/bin/zsh\nsetopt NO_PROMPT_SUBST; smiley=x; main='${smiley} >'; PROMPT=$main"]
prop_checkUnusedZshPromptPieceDiscarded = all (verifyCodesTree checkUnusedAssignments [2034]) $ map script [
    "PROMPT=$(printf '%s' \"$main\" >/dev/null; printf '%s' ok)",
    "PROMPT=$(printf '%s' \"${#main}\")",
    "PROMPT=\"$main\"; PS1=plain",
    "PROMPT=\"$main\"; unset PS1",
    "PROMPT=\"$main\"; unset smiley",
    "PROMPT=\"$main\"; unset -m 'smil*'",
    "PROMPT=\"$main\" true",
    "f() { main=plain; }; f; PROMPT=\"$main\"",
    "main=plain; PROMPT=\"$main\""]
  where
    script end = "#!/bin/zsh\nsetopt promptsubst\nsmiley=x\nmain='${smiley} >'\n" ++ end
prop_checkUnusedZshPromptPieceScopes = all (verifyCodesTree checkUnusedAssignments [2034]) [
    "#!/bin/zsh\nsetopt promptsubst\nsmiley=x\nf() { local main='${smiley} >'; print -r -- \"$main\"; }\nmain=plain\nPROMPT=\"$main\"",
    "#!/bin/zsh\nsetopt promptsubst\nprecmd() { local smiley=x; local main='${smiley} >'; RPROMPT=\"$main\"; }"]
prop_checkUnusedZsh3 = verifyNotTree checkUnusedAssignments "#!/bin/zsh\nlines=x; print -l ${(f)lines}"
prop_checkUnusedZsh4 = verifyTree checkUnusedAssignments "#!/bin/bash\nBUFFER=x"
prop_checkUnassignedZshSpec1 = verifyNotTree checkUnassignedReferences "#!/bin/zsh\n_alternative 'a:b:{compadd \"$expl[@]\" $later}'"
prop_checkUnassignedZshSpec2 = verifyTree checkUnassignedReferences "#!/bin/zsh\n_alternative \"$missing\""
prop_checkUnusedZshSpec1 = verifyNotTree checkUnusedAssignments "#!/bin/zsh\noutputs='-a'\n_arguments '($outputs)-j[x]'"
prop_checkUnusedZshFp1 = verifyNotTree checkUnusedAssignments "#!/bin/zsh\nlocal ret=1\ntrue && ret=0\nreturn ret"
prop_checkUnusedZshFp2 = verifyNotTree checkUnusedAssignments "#!/bin/zsh\nlocal expl\n_wanted tag expl 'd' compadd a"
prop_checkUnusedZshFp3 = verifyTree checkUnusedAssignments "#!/bin/zsh\nlocal ret=1"
prop_checkUnusedZshFp4 = verifyTree checkUnusedAssignments "#!/bin/bash\nret=0\nreturn ret"
prop_checkUnusedZshFp5 = verifyNotTree checkUnusedAssignments "#!/bin/zsh\nZSH_THEME_GIT_PROMPT_PREFIX='git:('"
prop_checkUnusedZshFp6 = verifyTree checkUnusedAssignments "#!/bin/bash\nZSH_THEME_GIT_PROMPT_PREFIX='git:('"
prop_checkUnusedZshFp7 = verifyNotTree checkUnusedAssignments "#!/bin/zsh\nprompt_x_setup() { prompt_opts=(cr subst); }\nhook() { hook_com[staged]=x; }"
prop_checkUnusedZshFp8 = verifyTree checkUnusedAssignments "#!/bin/zsh\nZSH_THEME_GIT_PROMPT_PREFIX='git:('\nTHEME_COLOR=red"
prop_checkUnusedZshFp9 = verifyNotTree checkUnusedAssignments "#!/bin/zsh\ntypeset -g POWERLEVEL9K_MODE=nerdfont-v3\nSPACESHIP_CHAR_SYMBOL='> '"
prop_checkUnusedZshFp10 = verifyTree checkUnusedAssignments "#!/bin/bash\nPOWERLEVEL9K_MODE=nerdfont-v3"
prop_checkUnusedZshSortedCompletion = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nlocal -a ids=(a b); _wanted usb expl desc compadd -o numeric -a ids"
prop_checkUnusedZshSortWord = verifyTree checkUnusedAssignments
    "#!/bin/zsh\nnumeric=unused; compadd -a -o numeric -- values"
prop_checkUnusedZshDoubleQuotedSpec = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nlocal -A funcs; _arguments \"-f[functions]:name:compadd -k funcs\""
prop_checkUnusedZshBracedSpec = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nchoices=(a b); candidates=(c d); _arguments \"1: :{_describe 'choice' choices; compadd -a candidates}\""
prop_checkUnusedZshBracedSpecLiteral = verifyTree checkUnusedAssignments
    "#!/bin/zsh\nchoices=(a b); _arguments \"1: :{print _describe 'choice' choices}\""
prop_checkUnusedZshBracedValues = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nopts=(-Q); _arguments \"1: :{_values -O opts 'choice' a b}\""
prop_checkUnusedZshBracedOptionAlternatives = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nrules=(foo bar); _arguments {-i,--include=}\"[include]:code:{_describe 'rule code' rules}\""
prop_checkUnusedZshPaddingWidth = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nlocal width=5; print -- \"${(l:width::x:):-}\""
prop_checkUnusedZshPaddingText = verifyTree checkUnusedAssignments
    "#!/bin/zsh\nlocal width=5; print -- \"${(r:4::width:):-}\""
prop_checkUnusedZshZtrArithmetic = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nlocal -i res=1; ztr test '(( res ))' 'status check'"
prop_checkUnusedZshZtrDescription = verifyTree checkUnusedAssignments
    "#!/bin/zsh\nlocal res=1; ztr test 'true' '(( res ))'"
prop_checkUnusedZshZtrPlainString = verifyTree checkUnusedAssignments
    "#!/bin/zsh\nlocal res=1; print '(( res ))'"
prop_checkUnusedZshZtrTeardown = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nZTR_TEARDOWN_ARGS=fixture; ztr test 'true' 'description'"
prop_checkUnusedZshZtrNameWithoutRunner = verifyTree checkUnusedAssignments
    "#!/bin/zsh\nZTR_TEARDOWN_ARGS=fixture; print ready"
prop_checkUnusedZshSpecArray = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\ntargets=(a b); specs=( '--target[target]:name:($targets)' ); _arguments \"$specs[@]\""
prop_checkUnusedZshRegexArray = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nlocal nat; local -a excl; rules=( -'[[ $nat = test ]]' ':tag:desc:compadd -F \"( ${(q)excl} )\"' ); _regex_arguments \"$rules[@]\""
prop_checkUnusedZshSpecDescription = verifyTree checkUnusedAssignments
    "#!/bin/zsh\ntargets=(a b); _arguments \"-f[mentions compadd -k targets]:name:_files\""
prop_checkUnusedZshValuesDescription = verifyTree checkUnusedAssignments
    "#!/bin/zsh\nvalue=1; _values \"a:b:\\$value\" example"
prop_checkUnusedZshSpecScope = verifyTree checkUnusedAssignments
    "#!/bin/zsh\nf() { local value=1; print -r -- '-f[item]:name:($value)'; }; g() { local specs=('-v[verbose]'); _arguments \"$specs[@]\"; }"
prop_checkUnusedZshFramework = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nMODE_INDICATOR=vim; HISTORY_SUBSTRING_SEARCH_HIGHLIGHT_FOUND=bold; ZSH_AUTOSUGGEST_USE_ASYNC=1; P9K_TASKWARRIOR_OVERDUE_COUNT=0; VCS_STATUS_REMOTE_BRANCH=main; SHUNIT_PARENT=$0"
prop_checkUnusedZshFrameworkTypo = verifyTree checkUnusedAssignments
    "#!/bin/zsh\nZSH_AUTOSUGGEST_USE_ASYNCC=1"
prop_checkUnusedZshFrameworkBash = verifyTree checkUnusedAssignments
    "#!/bin/bash\nMODE_INDICATOR=vim"
prop_checkUnusedZshPromptExpansion = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\npayload=test; typeset -g POWERLEVEL9K_VCS_CONTENT_EXPANSION='${$((formatter(1)))+${payload}}'"
prop_checkUnusedZshOrdinaryString = verifyTree checkUnusedAssignments
    "#!/bin/zsh\npayload=test; print -r -- '$payload'"
prop_checkUnusedZshTuple = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nfor skip value in a b c d; do print -r -- \"$value\"; done"
prop_checkUnusedZshSingleIterator = verifyTree checkUnusedAssignments
    "#!/bin/zsh\nfor value in a b; do print hello; done"
prop_checkUnusedZshTupleThenAssignment = verifyTree checkUnusedAssignments
    "#!/bin/zsh\nfor skip value in a b; do print -r -- \"$value\"; done\nskip=other"
prop_checkUnusedZshComputedCompadd = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nlocal -a disp=(a) skip=(b); _alternative \"types:type:compadd -S '' -d disp -F skip ${(k)filters:l}\""
prop_checkUnusedZshComputedCompaddWord = verifyTree checkUnusedAssignments
    "#!/bin/zsh\nlocal -a disp=(a); _alternative \"types:type:compadd -S '' ${(k)filters:l} disp\""
prop_checkUnusedZshMatchNumber = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\ni=1; print ${(MSI.i.)devices##[^0-9]<->}"
prop_checkUnusedZshSearchIndex = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\ncdir=-2; print ${${words}[(R)/*,cdir]} ${words[(R)/*,cdir]}"
prop_checkUnusedBashParenthesizedIndex = verifyNotTree checkUnusedAssignments
    "#!/bin/bash\ni=1; echo ${arr[(i)]}"
prop_checkUnusedZshSearchPattern = verifyTree checkUnusedAssignments
    "#!/bin/zsh\nfile=-2; print ${words[(R)(-f|-file)]}"
prop_checkUnusedZshRestSpec = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nlocal -A funcs=(); _arguments \"-f[functions]:*:function:compadd -k funcs\""
prop_checkUnusedZshSharedGlobal = verifyNotTree checkUnusedAssignments
    "# shellcheck shell=zsh\nMY_SETTING=1; f() { result=2; typeset -g other=3; }"
prop_checkUnusedZshCompletionGlobal = verifyTree checkUnusedAssignments
    "# shellcheck shell=zsh\n_foo() { _arguments '-a[all]' && ret=0; }"
prop_checkUnusedZshBesideCompletion = verifyNotTree checkUnusedAssignments
    "# shellcheck shell=zsh\nMY_SETTING=1; _foo() { _arguments '-a[all]'; }; compdef _foo foo"
prop_checkUnusedZshDiscarded = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nread -r junk value; print $value"
prop_checkUnusedBashDiscarded = verifyTree checkUnusedAssignments
    "#!/bin/bash\nread -r junk value; echo $value"
prop_checkUnusedZshScriptGlobal = verifyTree checkUnusedAssignments
    "#!/bin/zsh\nMY_SETTING=1"
prop_checkUnusedZshLoaderGlobal = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nMY_SETTING=1; source lib.zsh"
prop_checkUnusedZshLocal = verifyTree checkUnusedAssignments
    "# shellcheck shell=zsh\nf() { local result=1; }"
prop_checkUnusedZshTypesetLocal = verifyTree checkUnusedAssignments
    "# shellcheck shell=zsh\nf() { typeset -a result=(1); }"
prop_checkUnusedZshMisspelledGlobal = verifyTree checkUnusedAssignments
    "# shellcheck shell=zsh\ncounter=0; conuter=1; echo $counter"
prop_checkUnusedZshPrivateCompanion = verifyNotTree checkUnusedAssignments
    "# shellcheck shell=zsh\ntypeset -gA _DEMO_LABEL\nf() { DEMO_LABEL=${_DEMO_LABEL[$1]}; }"
prop_checkUnusedZshUndeclaredPrivateCompanion = verifyCodesTree checkUnusedAssignments [2034]
    "# shellcheck shell=zsh\nDEMO_LABEL=demo; print -r -- \"$_DEMO_LABEL\""
prop_checkUnusedZshVcsInfoHook = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nfunction +vi-git-st {\n  hook_com[branch]=main\n  ret=1\n}"
prop_checkUnusedZshVcsInfoNested = verifyTree checkUnusedAssignments
    "#!/bin/zsh\nfunction +vi-git-st { helper() { ret=1; }; helper; }"
prop_checkUnusedZshVcsInfoSubshell = verifyTree checkUnusedAssignments
    "#!/bin/zsh\nfunction +vi-git-st { ( ret=1 ); }"
prop_checkUnusedZshVcsInfoPrefixAlone = verifyCodesTree checkUnusedAssignments [2034]
    "#!/bin/zsh\nfunction +vi-tool {\n  hook_com[branch]=main\n  ret=1\n}\n+vi-tool"
prop_checkUnusedZshVcsInfoShadowedRet = verifyCodesTree checkUnusedAssignments [2034]
    "#!/bin/zsh\nfunction +vi-git-st { local ret=1; }\nautoload -Uz vcs_info\nvcs_info"
prop_checkUnusedZshVcsInfoHookOnly = verifyTree checkUnusedAssignments
    "#!/bin/zsh\nfunction +vi-git-st { true; }\ng() { ret=1; }"
prop_checkUnusedZshVcsInfoEarlierRet = verifyCodesTree checkUnusedAssignments [2034]
    "#!/bin/zsh\nfunction +vi-a { local ret=1; }\nfunction +vi-x { ret=1; }"
prop_checkUnusedZshVcsInfoTwoHooks = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nfunction +vi-a { ret=0; }\nfunction +vi-x { emulate -L zsh; ret=1; }\nzstyle ':vcs_info:git+set-message:*' hooks a x"
prop_checkUnusedZshVcsInfoHiddenDeclarations = all (verifyTree checkUnusedAssignments) [
    "#!/bin/zsh\nfunction +vi-x { builtin local ret; ret=1; }",
    "#!/bin/zsh\nfunction +vi-x { noglob typeset ret; ret=1; }",
    "#!/bin/zsh\nfunction +vi-x { local \"ret=0\"; ret=1; }",
    "#!/bin/zsh\nfunction +vi-x { local $name; ret=1; }",
    "#!/bin/zsh\nfunction +vi-x { typeset -m 'r*'; ret=1; }",
    "#!/bin/zsh\nfunction +vi-x { eval \"$code\"; ret=1; }",
    "#!/bin/zsh\nalias l=local\nfunction +vi-x { ret=1; }"]
prop_checkUnusedZshVcsInfoRunHere = all (verifyTree checkUnusedAssignments) [
    "#!/bin/zsh\nfunction +vi-x { ret=1; }\nprecmd_functions+=(+vi-x)",
    "#!/bin/zsh\nfunction +vi-x { ret=1; }\nnoglob +vi-x",
    "#!/bin/zsh\nfunction +vi-x { ret=1; }\nprecmd_functions+=(${:-+vi-x})",
    "#!/bin/zsh\nfunction +vi-x { ret=1; }\nadd-zsh-hook precmd '+vi-x'",
    "#!/bin/zsh\nfunction +vi-x helper { ret=1; }\nhelper",
    "#!/bin/zsh\nfunction +vi-x { emulate -L sh; print a | while read -r; do ret=1; done; }"]
prop_checkUnusedZshVcsInfoUnsetsRet = verifyCodesTree checkUnusedAssignments [2034]
    "#!/bin/zsh\nfunction +vi-x { ret=1; unset ret; }"
prop_checkUnusedZshVcsInfoEscapedHookName = verifyCodesTree checkUnusedAssignments [2034]
    "#!/bin/zsh\nfunction +vi-x { ret=1; }\n$'+vi-\\x78'"
prop_checkUnusedZshVcsInfoOtherHookName = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nfunction +vi-x { ret=1; }\nprecmd_functions+=(+vi-xy)"
prop_checkUnusedBashGlobal = verifyTree checkUnusedAssignments
    "# shellcheck shell=bash\nMY_SETTING=1"
prop_checkUnusedZshComputedName = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nf() { local -a cmds_3=(a); compadd -a cmds_$1; }"
prop_checkUnusedZshComputedSuffix = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nf() { local classic_left=1 name=${1}_left; print ${(P)name}; }"
prop_checkUnusedZshComputedWord = verifyTree checkUnusedAssignments
    "#!/bin/zsh\nf() { local -a cmds_3=(a); print cmds_$1; }"
prop_checkUnusedZshPassedName = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nf() { local -a manip=(a b) tree=(c); for x in manip tree; do _describe desc $x; done; }"
prop_checkUnusedZshSameWord = verifyTree checkUnusedAssignments
    "#!/bin/zsh\nf() { local -a manip=(a b); print manip; }"
prop_checkUnusedZshUnrelatedName = verifyTree checkUnusedAssignments
    "#!/bin/zsh\nlocal -a abandoned=(a); print abandoned; compadd -a \"$active\""
prop_checkUnusedZshReadPlaceholder = verifyTree checkUnusedAssignments
    "#!/bin/zsh\nignored=unread; read -r value; print $value"
prop_checkUnusedZshOutputOnly = verifyTree checkUnusedAssignments
    "#!/bin/zsh\nzstyle -s ':example' theme unused; zparseopts -A opts h=help"
prop_checkUnused0 = verifyNotTree checkUnusedAssignments "var=foo; echo $var"
prop_checkUnused1 = verifyTree checkUnusedAssignments "var=foo; echo $bar"
prop_checkUnused2 = verifyNotTree checkUnusedAssignments "var=foo; export var;"
prop_checkUnused3 = verifyTree checkUnusedAssignments "for f in *; do echo '$f'; done"
prop_checkUnused4 = verifyTree checkUnusedAssignments "local i=0"
prop_checkUnused5 = verifyNotTree checkUnusedAssignments "read lol; echo $lol"
prop_checkUnused6 = verifyNotTree checkUnusedAssignments "var=4; (( var++ ))"
prop_checkUnused7 = verifyNotTree checkUnusedAssignments "var=2; $((var))"
prop_checkUnused8 = verifyTree checkUnusedAssignments "var=2; var=3;"
prop_checkUnused9 = verifyNotTree checkUnusedAssignments "read ''"
prop_checkUnused10 = verifyNotTree checkUnusedAssignments "read -p 'test: '"
prop_checkUnused11 = verifyNotTree checkUnusedAssignments "bar=5; export foo[$bar]=3"
prop_checkUnused12 = verifyNotTree checkUnusedAssignments "read foo; echo ${!foo}"
prop_checkUnused13 = verifyNotTree checkUnusedAssignments "x=(1); (( x[0] ))"
prop_checkUnused14 = verifyNotTree checkUnusedAssignments "x=(1); n=0; echo ${x[n]}"
prop_checkUnused15 = verifyNotTree checkUnusedAssignments "x=(1); n=0; (( x[n] ))"
prop_checkUnused16 = verifyNotTree checkUnusedAssignments "foo=5; declare -x foo"
prop_checkUnused16b = verifyNotTree checkUnusedAssignments "f() { local -x foo; foo=42; bar; }; f"
prop_checkUnused17 = verifyNotTree checkUnusedAssignments "read -i 'foo' -e -p 'Input: ' bar; $bar;"
prop_checkUnused18 = verifyNotTree checkUnusedAssignments "a=1; arr=( [$a]=42 ); echo \"${arr[@]}\""
prop_checkUnused19 = verifyNotTree checkUnusedAssignments "a=1; let b=a+1; echo $b"
prop_checkUnused20 = verifyNotTree checkUnusedAssignments "a=1; PS1='$a'"
prop_checkUnused21 = verifyNotTree checkUnusedAssignments "a=1; trap 'echo $a' INT"
prop_checkUnused22 = verifyNotTree checkUnusedAssignments "a=1; [ -v a ]"
prop_checkUnused23 = verifyNotTree checkUnusedAssignments "a=1; [ -R a ]"
prop_checkUnused24 = verifyNotTree checkUnusedAssignments "mapfile -C a b; echo ${b[@]}"
prop_checkUnused25 = verifyNotTree checkUnusedAssignments "readarray foo; echo ${foo[@]}"
prop_checkUnused26 = verifyNotTree checkUnusedAssignments "declare -F foo"
prop_checkUnused27 = verifyTree checkUnusedAssignments "var=3; [ var -eq 3 ]"
prop_checkUnused28 = verifyNotTree checkUnusedAssignments "var=3; [[ var -eq 3 ]]"
prop_checkUnused29 = verifyNotTree checkUnusedAssignments "var=(a b); declare -p var"
prop_checkUnused30 = verifyTree checkUnusedAssignments "let a=1"
prop_checkUnused31 = verifyTree checkUnusedAssignments "let 'a=1'"
prop_checkUnused32 = verifyTree checkUnusedAssignments "let a=b=c; echo $a"
prop_checkUnused33 = verifyNotTree checkUnusedAssignments "a=foo; [[ foo =~ ^{$a}$ ]]"
prop_checkUnused34 = verifyNotTree checkUnusedAssignments "foo=1; (( t = foo )); echo $t"
prop_checkUnused35 = verifyNotTree checkUnusedAssignments "a=foo; b=2; echo ${a:b}"
prop_checkUnused36 = verifyNotTree checkUnusedAssignments "if [[ -v foo ]]; then true; fi"
prop_checkUnused37 = verifyNotTree checkUnusedAssignments "fd=2; exec {fd}>&-"
prop_checkUnused38 = verifyTree checkUnusedAssignments "(( a=42 ))"
prop_checkUnused39 = verifyNotTree checkUnusedAssignments "declare -x -f foo"
prop_checkUnused40 = verifyNotTree checkUnusedAssignments "arr=(1 2); num=2; echo \"${arr[@]:num}\""
prop_checkUnused41 = verifyNotTree checkUnusedAssignments "@test 'foo' {\ntrue\n}\n"
prop_checkUnused42 = verifyNotTree checkUnusedAssignments "DEFINE_string foo '' ''; echo \"${FLAGS_foo}\""
prop_checkUnused43 = verifyTree checkUnusedAssignments "DEFINE_string foo '' ''"
prop_checkUnused44 = verifyNotTree checkUnusedAssignments "DEFINE_string \"foo$ibar\" x y"
prop_checkUnused45 = verifyTree checkUnusedAssignments "readonly foo=bar"
prop_checkUnused46 = verifyTree checkUnusedAssignments "readonly foo=(bar)"
prop_checkUnused47 = verifyNotTree checkUnusedAssignments "a=1; alias hello='echo $a'"
prop_checkUnused48 = verifyNotTree checkUnusedAssignments "_a=1"
prop_checkUnused49 = verifyNotTree checkUnusedAssignments "declare -A array; key=a; [[ -v array[$key] ]]"
prop_checkUnused50 = verifyNotTree checkUnusedAssignments "foofunc() { :; }; typeset -fx foofunc"
prop_checkUnused51 = verifyTree checkUnusedAssignments "x[y[z=1]]=1; echo ${x[@]}"
prop_checkUnused52 = verifyNotTree checkUnusedAssignments "set -o allexport\nfoo=bar"
prop_checkUnused53 = verifyNotTree checkUnusedAssignments "run --separate-stderr true"
prop_checkUnused54 = verifyNotTree checkUnusedAssignments "#!/usr/bin/env bats\n@test 'foo' { true; }"
prop_checkUnused55 = verifyTree checkUnusedAssignments "run=1"
prop_checkUnused56 = verifyNotTree checkUnusedAssignments "run foo bar"
prop_checkUnused57 = verifyTree checkUnusedAssignments "#!/usr/bin/env bats\n@test 'foo' { output=$(true); }"

prop_checkUnusedZshDeferredEval = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\npayload=test; eval \"print -- \\${(j(|))~payload}\""
prop_checkUnusedZshLaterText = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\ncmd=foo; cpp='prefix=( $cmd ${(kv)opts} )'; eval \"$cpp\""
prop_checkUnusedZshLaterAwk = verifyTree checkUnusedAssignments
    "#!/bin/zsh\ni=1; awk '{ print $i }' file"
prop_checkUnusedZshReadAnswer = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nif read -q choice; then :; fi; if read -rq \"reply_to?Sure? \"; then :; fi"
prop_checkUnusedZshReadKey = verifyTree checkUnusedAssignments
    "#!/bin/zsh\nread -k 1 choice"
prop_checkUnusedZshTestRunner = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nABBR_SET=0; ztr test 'true' 'x'"
prop_checkUnusedZshLoadingFunction = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nmain() { local test_x=1; for f in *.t; do . $f; done; }; main"
prop_checkUnusedZshLoadingElsewhere = verifyTree checkUnusedAssignments
    "#!/bin/zsh\nmain() { local test_x=1; }; other() { . $1; }; main; other x"
prop_checkUnusedZshLaterEscaped = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nlocal -a fts=(a); eval \"(( \\${#fts} ))\""
prop_checkUnusedZshGuardInArray = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nlocal comma=1; rule=( // -'(( ! comma ))' ); _regex_arguments \"$rule[@]\""
prop_checkUnusedZshOptionArray = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nzformat -a list '-' a b; disp=(-ld list); _wanted x expl y compadd \"$disp[@]\" - a"
prop_checkUnusedZshLabelElsewhere = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nlocal expl out; _main_complete - '' _wanted etags expl 'tag' compadd a; _wanted \"$opt\" lines out 'line' compadd b"
prop_checkUnusedZshHelperOptions = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nlocal -a dedup=(a); _sys_calls -n $suf -F dedup"
prop_checkUnusedZshEmptyDescription = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nlocal -a fmts=(a); _alternative 'formats:: _describe -t formats \"built-in format\" fmts'"
prop_checkUnusedZshSpecNames = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nlocal -a prio=(a b) common=( '(-p)'{-p,--prio}'[x]:prio:_multi_parts . prio' ); _arguments ${(M)common:#*p*}"
prop_checkUnusedZshSpecWrapper = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nlocal -a ipath=(a); _x_arguments \"-goto[x]:image name:_files -W ipath -g '*(#i)(${(j:|:)ext})'\""
prop_checkUnusedZshSpecPrefix = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nlocal -a nat=(a); rule=( ':options:option:$ca -F line $=nat[1]' ); _regex_arguments \"$rule[@]\""
prop_checkUnusedZshEvaluated = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nlocal -A texts=(a b); f \"${(e):-\\$texts$index}\""
prop_checkUnusedZshLabelInSpec = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nlocal expl; local -a labels=(a); _arguments '1:label: _wanted -x labels expl label compadd -a labels'"
prop_checkUnusedZshIndexCopy = verifyTree checkUnusedAssignments
    "#!/bin/zsh\nf() { local -i left=1; index=left; print $index; }; f"
prop_checkUnusedZshStoredHelp = verifyCodesTree checkUnusedAssignments [2034]
    "#!/bin/zsh\nendpoint=demo; help_text='Override with $endpoint'; print -r -- \"$help_text\""
prop_checkUnusedZshStoredGrepOptions = verifyCodesTree checkUnusedAssignments [2034]
    "#!/bin/zsh\nlabels=(a b); opts=(-a labels); grep \"$opts[@]\" file; compadd item"
prop_checkUnusedZshOrdinaryHelperOptions = verifyCodesTree checkUnusedAssignments [2034]
    "#!/bin/zsh\nlabels=(a b); _log() { print -r -- \"$@\"; }; _log -a labels"
prop_checkUnusedZshIndexName = verifyTree checkUnusedAssignments
    "#!/bin/zsh\nf() { local left=1; index=left; print $index; }; f"
prop_checkUnusedZshDeferredText = verifyTree checkUnusedAssignments
    "#!/bin/zsh\npayload=test; printf '%s\\n' '${(j(|))~payload}'"
prop_checkUnusedZshDeferredGuard = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nnest=1; rules=( $'-(( nest ))' ); _regex_arguments \"$rules[@]\""
prop_checkUnusedZshDeferredFileDirs = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nlocal -a dirs=(a b); _arguments '1:directory: _files -W dirs -g \"*.conf\"'"
prop_checkUnusedZshDeferredParts = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nlocal -a parts=(a b); _wanted \"$tag\" expl item _multi_parts . parts"
prop_checkUnusedZshDeferredOptions = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nlocal -a disp=(-ld labels) labels=(a b); compadd \"$disp[@]\" a b"
prop_checkUnusedZshDeferredOptionsLiteral = verifyTree checkUnusedAssignments
    "#!/bin/zsh\nlocal -a disp=(-ld labels) labels=(a b); printf '%s\\n' \"$disp[@]\""
prop_checkUnusedZshDeferredIndex = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nlocal -a content=(); local -i i=0; sysread 'content[++i]'; print -r -- \"$content\""
prop_checkUnusedZshDeferredArrayDifference = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nother=(x y); print -r -- \"${(u)${values#prefix}:|other}\""
prop_checkUnusedZshDeferredArrayText = verifyTree checkUnusedAssignments
    "#!/bin/zsh\nother=(x y); print -r -- \"${value:-text:^other}\""
prop_checkUnusedZshDeferredTie = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\ntypeset -T scalar array; array=(a b); print -r -- \"$scalar\""
prop_checkUnusedZshDeferredNumeric = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nlocal -i base=2 width='(base + 1) / 2'; [[ $width -ne base+1 ]]"
prop_checkUnusedZshDeferredInteger = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nlocal base=2; local -i width='(base + 1) / 2'; print -r -- \"$width\""
prop_checkUnusedZshDeferredScalar = verifyTree checkUnusedAssignments
    "#!/bin/zsh\nlocal base=2; local width='(base + 1) / 2'; print -r -- \"$width\""
prop_checkUnusedZshDeferredVcsOutput = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nlocal applied unapplied message; VCS_INFO_set-patch-format patches applied remaining unapplied context message"
prop_checkUnusedZshDeferredForwardedOutput = verifyTree checkUnusedAssignments
    "#!/bin/zsh\nlocal ret; _call_function ret _handler"
prop_checkUnusedZshDeferredLocalShadow = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nf() { local GIT_DIR; git status; }; f"
prop_checkUnusedZshDeferredLocalAssignment = verifyTree checkUnusedAssignments
    "#!/bin/zsh\nf() { local GIT_DIR=oops; :; }; f"

prop_checkUnusedZshStoredTitle = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\ntitle='$cmd[1]:t'; f() { local -a cmd; cmd=(${(z)1}); show \"$title\"; }; f x"
prop_checkUnusedZshStoredLoop = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nf() { local j; code='\nfor j in $list; do\n  wait $j\ndone'; eval \"$code\"; }; f"
prop_checkUnusedZshSpecsElsewhere = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nlocal -a names=(a b)\nf() { local -a names; names=(a); _g $args; }\nargs+=( '--x=[strategy]: :(($names))' )\n_arguments $args"
prop_checkUnusedZshSpecsInParameter = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nlocal -a buf args; local opt; buf=(a); opt='[buffering of std${buf[1]}]: :(x y)'; args=( '-i'$opt ); _arguments $args"
prop_checkUnusedZshCompletionData = verifyCodesTree checkUnusedAssignments [2034]
    "#!/bin/zsh\nlocal endpoint=demo; logger 'Using endpoint ($endpoint)'; compadd item"
prop_checkUnusedZshBareLiteralParameter = verifyCodesTree checkUnusedAssignments [2034]
    "#!/bin/zsh\nlocal endpoint=demo; logger '$endpoint'"
prop_checkUnusedZshStoredSpecExample = verifyCodesTree checkUnusedAssignments [2034]
    "#!/bin/zsh\nlocal -a paths=(here); local usage='--input[input]:path:_files -W paths'; print -r -- \"$usage\"; compadd item"
prop_checkUnusedZshPrintedSpecArray = verifyCodesTree checkUnusedAssignments [2034]
    "#!/bin/zsh\nlocal -a paths=(here) usage=('--input[input]:path:_files -W paths'); print -rl -- \"$usage[@]\"; compadd item"
prop_checkUnusedZshSpecHelpMentionsAction = verifyCodesTree checkUnusedAssignments [2034]
    "#!/bin/zsh\nlocal -a paths=(here); _arguments '--help[Example: _files -W paths prints candidates]: :_files'"
prop_checkUnusedZshStoredGuardExample = verifyCodesTree checkUnusedAssignments [2034]
    "#!/bin/zsh\nlocal count=2; local -a usage=( // -'(( count ))' ); print -rl -- \"$usage[@]\"; compadd item"
prop_checkUnusedZshStoredGuardForWrapper = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nlocal guard_count=2; local -a rules=( // -'(( guard_count ))' ); _run_rules \"$rules[@]\""
prop_checkUnusedZshUnrelatedCommandLabel = verifyCodesTree checkUnusedAssignments [2034]
    "#!/bin/zsh\nlocal candidate_labels=old; formatter=printf; \"$formatter\" '%s\\n' _wanted tag candidate_labels description"
prop_checkUnusedZshOptionalSequence = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nlocal candidate_labels; ${${(M)state:#*s}:+_sequence} _wanted -C \"$context[1]\" columns candidate_labels description compadd a"
prop_checkUnusedZshSplitSpecAction = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nlocal -a choices=(a b) specs=( '(-o --option)'{-o+,--option}'[help]:value:_multi_parts . choices' ); _wrapper \"$specs[@]\""
prop_checkUnusedZshHelpWithSyntax = verifyCodesTree checkUnusedAssignments [2034]
    "#!/bin/zsh\nlocal endpoint=demo; help_text='Usage: tool [--endpoint ${endpoint}]'; print -r -- \"$help_text\""
prop_checkUnusedZshStoredCodeOnlyPrinted = verifyCodesTree checkUnusedAssignments [2034]
    "#!/bin/zsh\nlocal endpoint=demo; help_text='result=($endpoint)'; print -r -- \"$help_text\""
prop_checkUnusedZshPrintedSpecExample = verifyCodesTree checkUnusedAssignments [2034]
    "#!/bin/zsh\nlocal -a paths=(here); print -- 'Example: _files -W paths'; compadd item"
prop_checkUnusedZshCompletionArrayElement = verifyCodesTree checkUnusedAssignments [2034]
    "#!/bin/zsh\nlocal -a candidates=(here) flags=(-a candidates); _path_files -W \"$flags[1]\""
prop_checkUnusedZshSeparateOptionScopes = verifyCodesTree checkUnusedAssignments [2034]
    "#!/bin/zsh\nf() { local -a choices=(a) flags=(-a choices); print -l -- \"$flags[@]\"; }\ng() { local -a flags=(-q); _files \"$flags[@]\"; }\nf; g"
prop_checkUnusedZshWrapperOptionArray = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nlocal -a labels=(a) opts=(-F labels); _sys_calls \"$opts[@]\""
prop_checkUnusedZshDefaultUser = verifyNotTree checkUnusedAssignments "#!/bin/zsh\nPOWERLEVEL9K_LEFT_PROMPT_ELEMENTS=(context)\nDEFAULT_USER=$(whoami)"
prop_checkUnusedZshDefaultUserUnrelated = verifyTree checkUnusedAssignments "#!/bin/zsh\nDEFAULT_USER=guest\nprint done"
prop_checkUnusedZshDefaultUserLocal = verifyTree checkUnusedAssignments "#!/bin/zsh\nPOWERLEVEL9K_LEFT_PROMPT_ELEMENTS=(context)\nf() { local DEFAULT_USER=guest; }"
prop_checkUnusedZshPrintfShadow = verifyTree checkUnusedAssignments "#!/bin/zsh\nprintf() { print -r -- \"$@\"; }\nvalue=1\nprintf %d value"
prop_checkUnusedZshPrintfExplicit = verifyNotTree checkUnusedAssignments "#!/bin/zsh\nprintf() { print -r -- \"$@\"; }\nvalue=1\nbuiltin printf %d value"
-- zsh: allexport set in a function that keeps its options local holds only there
prop_checkUnusedZshLocalAllexport1 = verifyNotTree checkUnusedAssignments "#!/bin/zsh\nf() { setopt localoptions allexport; x=1; }"
prop_checkUnusedZshLocalAllexport2 = verifyTree checkUnusedAssignments "#!/bin/zsh\nf() { setopt localoptions allexport; }\nx=1"
prop_checkUnusedZshBodyUnused = verifyCodesTree checkUnusedAssignments [2034]
    "#!/usr/bin/env zsh\nemulate -L zsh\nbuiltin source \"$1\"\nlocal QED=$REPLY"
prop_checkUnusedZshBuiltinSourceBeforeLocal = verifyCodesTree checkUnusedAssignments [2034]
    "#!/bin/zsh\nf() { builtin source \"$1\"; local PLUGIN_UNUSED=1; }; f x"
prop_checkUnusedZshExternalSource = verifyCodesTree checkUnusedAssignments [2034]
    "#!/bin/zsh\nf() { local PLUGIN_UNUSED=1; command source \"$1\"; }; f x"
prop_checkUnusedZshExternalHelper = verifyCodesTree checkUnusedAssignments [2034]
    "#!/bin/zsh\nf() { local ZSHZ_LOCK_TIMEOUT=30; command zshz_exec; }; f"
prop_checkUnusedZshUnresolvedHelper = verifyCodesTree checkUnusedAssignments [2034]
    "#!/bin/zsh\nf() { local ZSHZ_LOCK_TIMEOUT=30; zshz_exec; }; f"
prop_checkUnusedBashCalledHelper = verifyTree checkUnusedAssignments
    "#!/bin/bash\nf() { local ZSHZ_LOCK_TIMEOUT=30; _zshz_precmd; }; f"
prop_checkUnusedZshNameTable = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nf() {\nlocal -a one_opts=(x)\nlocal -a table=('a:First:one_opts')\nlocal s n\nfor s in $table; do n=${s##*:}; print -r -- ${(P)n}; done\n}\nf"
prop_checkUnusedZshNameTableWithoutP = verifyCodesTree checkUnusedAssignments [2034]
    "#!/bin/zsh\nf() {\nlocal -a one_opts=(x)\nlocal -a table=('a:First:one_opts')\nlocal s\nfor s in $table; do print -r -- ${s##*:}; done\n}\nf"
prop_checkUnusedZshNameTableIndirectField = verifyCodesTree checkUnusedAssignments [2034]
    "#!/bin/zsh\nf() {\nlocal label=x\nlocal -a one_opts=(x) table=('a:label:one_opts')\nlocal s\nfor s in \"${table[@]}\"; do print -r -- \"${(P)${s##*:}}\"; done\n}\nf"
prop_checkUnusedZshNameTableUnrelatedRead = verifyCodesTree checkUnusedAssignments [2034]
    "#!/bin/zsh\nf() {\nlocal -a unused=(x) table=('a:First:unused')\nprint -r -- \"$table\" \"${(P)${:-HOME}}\"\n}\nf"
prop_checkUnusedZshNameTableOverwrittenRow = verifyCodesTree checkUnusedAssignments [2034]
    "#!/bin/zsh\nf() {\nlocal -a unused=(x) table=('a:First:unused')\nlocal s\nfor s in $table; do s=a:First:HOME; print -r -- ${(P)${s##*:}}; done\n}\nf"
prop_checkUnusedZshNameTableLaterBinding = verifyCodesTree checkUnusedAssignments [2034]
    "#!/bin/zsh\nf() {\nlocal -a unused=(x)\nlocal s\nfor s in $table; do print -r -- ${(P)${s##*:}}; done\nlocal -a table=('a:First:unused')\n}\nf"
prop_checkUnusedZshNameTableUnset = verifyCodesTree checkUnusedAssignments [2034]
    "#!/bin/zsh\nf() {\nlocal -a unused=(x) table=('a:First:unused')\nlocal s\nunset table\nfor s in $table; do print -r -- ${(P)${s##*:}}; done\n}\nf"
prop_checkUnusedZshNameTableDeclaredTemp = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nf() {\nlocal -a one_opts=(x) table=('a:First:one_opts')\nfor s in \"${table[@]}\"; do\nlocal n=\"${s##*:}\"\nprint -r -- \"${(P)n}\"\nn=HOME\ndone\n}\nf"
prop_checkUnusedZshNameTableTempRebound = verifyCodesTree checkUnusedAssignments [2034]
    "#!/bin/zsh\nf() {\nlocal -a unused=(x) table=('a:First:unused')\nfor s in \"${table[@]}\"; do\nlocal n=\"${s##*:}\"\nprint -r -- \"${n::=HOME}\" \"${(P)n}\"\ndone\n}\nf"
prop_checkUnusedZshNameTableTempAttributes = verifyCodesTree checkUnusedAssignments [2034]
    "#!/bin/zsh\nf() {\nlocal -a UnusedOpts=(x) table=('a:First:UnusedOpts')\nlocal -l n\nfor s in \"${table[@]}\"; do\nlocal n=\"${s##*:}\"\nprint -r -- \"${(P)n}\"\ndone\n}\nf"
prop_checkUnusedZshNameTableShadowedDeclaration = verifyCodesTree checkUnusedAssignments [2034]
    "#!/bin/zsh\nalias typeset=:\nf() {\nlocal -a unused=(x) table=('a:First:unused')\nfor s in \"${table[@]}\"; do\ntypeset n=\"${s##*:}\"\nprint -r -- \"${(P)n}\"\ndone\n}\nf"
prop_checkUnusedZshNameTableQuotedJoin = verifyCodesTree checkUnusedAssignments [2034]
    "#!/bin/zsh\nf() {\nlocal -a unused=(x) used=(y) table=('a:First:unused' 'b:Second:used')\nfor s in \"$table\"; do print -r -- \"${used[@]}\" \"${(P)${s##*:}}\"; done\n}\nf"
prop_checkUnusedZshNameTableOpaqueWrite = verifyCodesTree checkUnusedAssignments [2034]
    "#!/bin/zsh\nf() {\nlocal -a unused=(x) table=('a:First:unused')\nbuiltin eval 'table=(a:Other:HOME)'\nfor s in \"${table[@]}\"; do print -r -- \"${(P)${s##*:}}\"; done\n}\nf"
prop_checkUnusedZshQualifierCode = all (verifyNotTree checkUnusedAssignments) [
    "#!/bin/zsh\nf() {\nlocal want=x\nprint -r -- *(Ne['_is $want'])\n}\nf",
    "#!/bin/zsh\nf() {\nlocal want=x\nprint -r -- $1/*(@Ne:'_is ${REPLY:P} $want':)\n}\nf"]
prop_checkUnusedZshQualifierNotCode = all (verifyCodesTree checkUnusedAssignments [2034]) [
    "#!/bin/zsh\nf() {\nlocal want=x\nprint -r -- note:'$want'\n}\nf",
    "#!/bin/zsh\nf() {\nlocal want=x\nprint -r -- *(N)'$want'\n}\nf"]
prop_checkUnusedZshQualifierLiteralPrefix = verifyCodesTree checkUnusedAssignments [2034]
    "#!/bin/zsh\nf() { local want=x; print -r -- 'text(e:''$want'; }; f"
prop_checkUnusedZshQualifierNoglob = verifyCodesTree checkUnusedAssignments [2034]
    "#!/bin/zsh\nf() { local want=x; noglob print -r -- *(Ne['_is $want']); }; f"
prop_checkUnusedZshQualifierDisabled = verifyCodesTree checkUnusedAssignments [2034]
    "#!/bin/zsh\nsetopt no_bare_glob_qual\nf() { local want=x; print -r -- *(e['$want']); }; f"
prop_checkUnusedZshQualifierLiteralCode = verifyCodesTree checkUnusedAssignments [2034]
    "#!/bin/zsh\nf() { local want=x; print -r -- *(Ne[\"print -r -- '\\$want'\"]); }; f"
prop_checkUnusedZshQualifierExplicit = verifyNotTree checkUnusedAssignments
    "#!/bin/zsh\nsetopt extended_glob\nf() { local want=x; print -r -- *(#qNe[\"_is \\$want\"]); }; f"
checkUnusedAssignments params t = execWriter (mapM_ warnFor unused)
  where
    flow = variableFlow params
    references = Map.union (Map.fromSet (const ()) readNames) defaultMap
    readNames = S.fromList [stripSuffix name | Reference (_, _, name) <- flow]

    assignments = Map.fromListWith (++) [(name, [token]) | Assignment (base, token, name, _) <- flow, isVariableName name, not $ isBats base]
    -- Variables set by bats' run (or pretended to be set by @test)
    -- are for the caller to check, if needed
    isBats t = case t of
        T_SimpleCommand _ _ (cmd:_) -> getLiteralString cmd == Just "run"
        T_BatsTest {} -> True
        _ -> False

    unused = Map.assocs $ Map.difference assignments references

    -- An assignment that vcs_info or the session reads says nothing about the
    -- other assignments of the name: the latest of those is the one asked.
    warnFor (name, written) = case dropWhile (readElsewhere name) written of
        token:_ ->
            unless ("_" `isPrefixOf` name || isZshException name token
                    || zshCanSuppressOption params "allexport" (hasAllexportAt params token) token) $
                warn (getId token) 2034 $
                    name ++ " appears unused. Verify use (or export if used externally)."
        [] -> return ()
    readElsewhere name token = shellType params == Zsh
        && (vcsInfoHookOutput name token || isAutoloadedGlobal name token || readsTableField name token)

    -- Prompt frameworks read settings that a theme or the user's config sets:
    -- Oh My Zsh's ZSH_THEME_*, powerlevel10k's POWERLEVEL9K_* and spaceship's SPACESHIP_*
    isZshException name token = shellType params == Zsh &&
        (any (`isPrefixOf` name) ["ZSH_THEME_", "POWERLEVEL9K_", "SPACESHIP_"]
            || name `elem` frameworkVariables || isTupleColumn token
            || name == "DEFAULT_USER" && promptConfig && zshCodeScope params token == Just (getId script)
            || name == "ZTR_TEARDOWN_ARGS" && any (isJust . ztrCodeArg) tokens
            || isSharedGlobal name token || isUsedByName name || intentionallyDiscarded name token
            || shadowsExternalParameter name token)

    -- A declared discard destination in read consumes a field, and one in
    -- zparseopts takes the options that aren't needed. The same
    -- spelling in an ordinary assignment is insufficient evidence.
    intentionallyDiscarded name token = name `elem` discardNames
        && (getClosestCommand (parentMap params) token >>= getCommandName) `elem` map Just ["read", "zparseopts"]
        || isAnswer token
    -- The status of read -q is the answer
    isAnswer token = fromMaybe False $ do
        T_Redirecting _ _ cmd@T_SimpleCommand {} <- getClosestCommand (parentMap params) token
        guard $ getCommandName cmd == Just "read"
        return $ "q" `elem` map snd (getAllFlags cmd)
    discardNames = ["discard", "discarded", "dummy", "garbage", "ignore", "ignored", "junk", "placeholder", "unused"]

    -- The declaration itself can temporarily hide the caller's value.
    shadowsExternalParameter name token =
        name `elem` ["REPLY2", "GIT_DIR", "GIT_WORK_TREE"] && fromMaybe False (do
            cmd:args <- getClosestCommand (parentMap params) token >>= getCommandArgv
            guard $ getLiteralString cmd == Just "local" && not (any isFlag args)
            return $ any ((== Just name) . getLiteralString) args)

    -- vcs_info runs a +vi-* hook function with `ret` in scope and reads it
    -- back when the hook returns (VCS_INFO_hook). That isn't so for a hook
    -- that declares its own ret, or may (behind builtin, quoted, in a word
    -- that isn't written out, with -m or eval), or sets it in a subshell, or
    -- runs under an emulation where a pipeline's last command is one too;
    -- nor for one that this file also runs or hands on by its name, or that
    -- has another: there the assignment makes a variable that nothing reads.
    -- An alias of the file can be any of these. When the hook uses the
    -- caller's hook_com, allow the last self-call used by autoloaded hooks.
    vcsInfoHookOutput name token = name == "ret" && fromMaybe False (do
        let (inside, outside) = break isFunction . NE.toList $ getPath (parentMap params) token
        T_Function _ _ _ function body <- listToMaybe outside
        let own = zshOwnTokens body
        guard $ "+vi-" `isPrefixOf` function && not (zshRunsInSubshell inside)
            && null (zshOtherFunctionNames params) && not (any zshOddFunctionName tokens)
            && not (any zshDefinesAlias tokens)
        let autoloadCall
                | any writesHookCom own && not (any (declaresInHook "hook_com") own) = zshAutoloadCall params
                | otherwise = Nothing
        return . not $ any (declaresInHook name) own || any (unsets name) own || any oddEmulation own
            || any (namesHook function autoloadCall) tokens)
    writesHookCom x = case x of
        T_Assignment _ _ "hook_com" (_:_) _ -> True
        _ -> False
    declaresInHook name x = case zshRunning ("eval" : declarations) x of
        Just ("eval", _) -> True
        Just (_, args) -> any (mayName name) args
        Nothing -> False
    declarations = ["local", "typeset", "declare", "private", "integer", "float", "readonly"]
    mayName name arg = case arg of
        T_Assignment _ _ assigned _ _ -> assigned == name
        _ -> case getLiteralString arg of
            Just s@(c:_) | c `elem` "-+" -> 'm' `elem` s
            Just s -> takeWhile (/= '=') s == name
            Nothing -> True
    oddEmulation x = case zshRunning ["emulate"] x of
        Just (_, args) -> maybe True ((`notElem` [[], ["zsh"]]) . dropWhile (`elem` ["-L", "-R", "-LR", "-RL"]))
            (mapM getLiteralString args)
        Nothing -> False
    namesHook function autoloadCall x = case x of
        T_NormalWord {} -> any (mentions function) (zshText x : mapMaybe literalPiece pieces)
            && not (any ((`elem` maybeToList autoloadCall) . getId) $ getPath (parentMap params) x)
        _ -> False
      where
        pieces = execWriter $ doAnalysis (tell . (:[])) x
        literalPiece (T_Literal _ text) = Just text
        literalPiece part@T_DollarSingleQuoted {} = Just $ zshText part
        literalPiece _ = Nothing
    mentions name s = or [name `isPrefixOf` rest && edge (take 1 $ reverse before) && edge (take 1 $ drop (length name) rest)
        | (before, rest) <- zip (inits s) (tails s)]
    edge = all (\c -> not (isAlphaNum c) && c `notElem` "_+.")

    -- zsh reads a file that ends by calling the function of its own name as
    -- that function's body when it's autoloaded. -g on a declaration outside
    -- the function only has an effect then: it makes a global for the rest of
    -- the shell, like the list of a prompt's hooks, where the top level of a
    -- script would make one without it. Not so in an anonymous function, where
    -- -g is needed either way; in a subshell or a job of its own, where it
    -- makes nothing that lasts; when the top level declares the name local,
    -- which -g then sets; or when the file unsets it.
    isAutoloadedGlobal name token = fromMaybe False $ do
        guard $ isJust (zshAutoloadCall params)
        T_Redirecting _ _ cmd@T_SimpleCommand {} <- getClosestCommand (parentMap params) token
        declaration <- getCommandName cmd
        guard $ declaration `elem` ["typeset", "declare", "integer", "float", "readonly"]
            && "g" `elem` map snd (getAllFlags cmd)
        let path = NE.toList $ getPath (parentMap params) token
        return $ not (any isFunctionOrAnonymous path || zshRunsInSubshell path)
            && not (S.member name topLocalNames || canEval || canUnsetAny || S.member name literalUnsets)
    canEval = any (isJust . zshRunning ["eval"]) tokens
    unsetArguments = concatMap unsetWords tokens
    canUnsetAny = any (maybe True isPatternUnset) unsetArguments
    literalUnsets = S.fromList $ catMaybes unsetArguments
    unsets name x = any (maybe True (\s -> s == name || isPatternUnset s)) (unsetWords x)
    isPatternUnset s = take 1 s == "-" && 'm' `elem` s
    unsetWords x = case zshRunning ["unset"] x of
        Just (_, args) -> map getLiteralString args
        Nothing -> []
    topLocalNames = S.fromList [name | Assignment (base@T_SimpleCommand {}, _, name, _) <- flow,
        not (any isFunctionOrAnonymous . NE.toList $ getPath (parentMap params) base),
        case getCommandName base of
            Just cmd | cmd `elem` ["local", "private"] -> True
            Just cmd | cmd `elem` ["typeset", "declare", "integer", "float", "readonly"] ->
                "g" `notElem` map snd (getAllFlags base)
            _ -> False]

    -- DEFAULT_USER is common outside prompts too. Require evidence of a
    -- supported prompt in this script before treating it as configuration.
    script = case t of T_Annotation _ _ root -> root; _ -> t
    promptConfig = any promptAssignment flow
    promptAssignment (Assignment (_, token, name, _)) =
        "POWERLEVEL9K_" `isPrefixOf` name || case token of
            T_Assignment _ _ "ZSH_THEME" [] value ->
                getLiteralString value `elem` map Just ["agnoster", "powerlevel9k/powerlevel9k", "powerlevel10k/powerlevel10k"]
            _ -> False
    promptAssignment _ = False

    -- These exact public parameters are read by the vi-mode, history search,
    -- autosuggestions, Powerlevel10k/gitstatus and shunit2 frameworks.
    frameworkVariables =
        ["MODE_INDICATOR", "HISTORY_SUBSTRING_SEARCH_HIGHLIGHT_FOUND",
         "HISTORY_SUBSTRING_SEARCH_HIGHLIGHT_NOT_FOUND", "HISTORY_SUBSTRING_SEARCH_GLOBBING_FLAGS",
         "ZSH_AUTOSUGGEST_USE_ASYNC", "P9K_TASKWARRIOR_OVERDUE_COUNT", "P9K_TASKWARRIOR_PENDING_COUNT",
         "VCS_STATUS_REMOTE_BRANCH", "SHUNIT_PARENT"]

    -- Each variable in a zsh tuple loop consumes a column. Removing an unused
    -- column changes which elements are assigned to the other variables.
    isTupleColumn (T_ForIn _ (_:_:_) _ _) = True
    isTupleColumn _ = False

    -- zsh: plugins, themes and functions are read into a running shell, where
    -- other files use the globals they set, and a script that loads files makes
    -- settings for them. A script that loads nothing has none to share, and
    -- neither does code that adds completions. One that's almost the name of a
    -- variable that's used here is still reported.
    isSharedGlobal name token =
        not isCompleteScript && (not (S.member name localNames) || S.member (scopeOf token) loadingScopes)
            && not (S.member (scopeOf token) completionScopes)
            && not (any (isSimilar name) usedNames)
    -- Only keep the existing exception for a direct, dynamic source.
    loadingScopes = S.fromList
        [scopeOf x | x@(T_SimpleCommand _ _ (cmd:file:_)) <- tokens
        , getLiteralString cmd `elem` [Just "source", Just "."]
        , isInZshFunction params x, isNothing $ getLiteralString file]
    scopeOf x = getId <$> find isScope (NE.toList $ getPath (parentMap params) x)
    isScope x = case x of
        T_AnonymousFunction {} -> False
        T_Script {} -> True
        _ -> isFunction x
    completionScopes = S.fromList [scopeOf x | x@T_SimpleCommand {} <- tokens, addsCompletions x]
    addsCompletions x = maybe False (`elem` completionCommands) $ getCommandName x
    completionCommands = [
        "_alternative", "_arguments", "_call_program", "_describe", "_files", "_message", "_normal",
        "_regex_arguments", "_requested", "_tags", "_values", "_wanted", "compadd", "compset"]
    isCompleteScript = hasShebang t
        && not (any (\x -> loadsFile x || zshNeedsOthers params x || zshIsBodySign params x) tokens)
    loadsFile x = case x of
        T_SourceCommand {} -> True
        T_SimpleCommand {} -> maybe False (`elem` ["source", "."]) $ getCommandName x
        _ -> False
    localNames = S.fromList [name | Assignment (base@T_SimpleCommand {}, _, name, _) <- flow, declaresLocal base]
    declaresLocal x =
        let flags = map snd $ getAllFlags x
            inFunction = any isFunction . NE.toList $ getPath (parentMap params) x
        in case getCommandName x of
            Just cmd | cmd `elem` ["local", "private"] -> True
            Just cmd | cmd `elem` ["typeset", "declare", "integer", "float", "readonly"] -> inFunction && "g" `notElem` flags
            _ -> False
    usedNames = [name | Reference (_, _, name) <- flow]
    -- Require a binding for the private name before treating it as a companion.
    isSimilar a b = a /= b && length a > 3 && abs (length a - length b) <= 1
        && not (b == '_' : a && Map.member b assignments)
        && (dist a b == 1 || isSwapped a b)
    isSwapped (a:b:as) (c:d:cs) | a /= c = a == d && b == c && as == cs
    isSwapped (a:as) (c:cs) | a == c = isSwapped as cs
    isSwapped _ _ = False

    tokens = execWriter $ doAnalysis (tell . (:[])) t
    -- zsh: ${(P)name}, compadd -a cmds_$x and _describe desc $x read variables
    -- whose names are put together or passed on as words. Text that's only
    -- printed isn't a name.
    isUsedByName name = usesNames && (S.member name passedWords || any (fits name) computedWords)
    usesNames = any readsByName tokens
    readsByName x = case x of
        T_DollarBraced _ _ l -> case concat $ oversimplify l of
            '(':rest -> 'P' `elem` zshFlagLetters rest
            _ -> False
        T_SimpleCommand _ _ ws ->
            case dropWhile (`notElem` map Just ["compadd", "_describe", "eval"]) $ map getLiteralString ws of
                Just "compadd" : args -> any takesNames args && Nothing `elem` args
                _ : args -> Nothing `elem` args
                _ -> False
        _ -> False
    takesNames arg = case arg of
        Just ('-':c:letters) -> c /= '-' && any (`elem` "ak") (c:letters)
        _ -> False
    passedWords = S.fromList $ concatMap wordsIn tokens

    -- Trace only the selected final field from an array used as loop input.
    -- An unrelated indirect expansion does not consume any field of a table.
    readsTableField name token = fromMaybe False $ do
        before <- tablePosition token
        at <- Map.lookup (tableScope token, name) fieldReads
        return $ before < at
    fieldReads = Map.fromListWith max
        [ ((scope, field), at)
        | (scope, at, entries) <- Map.elems consumedTables
        , Just text <- map getLiteralString entries
        , let (reversed, rest) = break (== ':') (reverse text)
        , not (null rest), let field = reverse reversed, isVariableName field ]
    consumedTables = Map.fromListWith laterUse (mapMaybe tableRead tokens)
    laterUse next@(_, at, _) prev@(_, earlier, _)
        | at > earlier = next
        | otherwise = prev
    tableScope = zshCodeScope params
    tablePosition node = fst <$> Map.lookup (getId node) (tokenPositions params)
    tableWrites = Map.fromListWith (++)
        [ ((tableScope binding, name), [(base, binding, value)])
        | Assignment (base, binding, name, value) <- flow ]
    writesValue (DataString SourceDeclaration) = False
    writesValue (DataArray SourceDeclaration) = False
    writesValue (DataString SourceChecked) = False
    writesValue _ = True

    tableRead expr@(T_DollarBraced _ True body) = do
        row <- indirectRow expr body
        loop@(T_ForIn _ [index] [input] _) <- find isFor (tablePath expr)
        guard $ row == index && tableScope loop == tableScope expr
        guard $ all ((== getId loop) . getId) (writesOf loop row)
            && not (any altersScalar (sitesOf loop row))
        (quoted, array) <- tableOperand input
        (name, suffix) <- span isVariableChar <$> getLiteralString array
        guard $ isVariableName name &&
            (suffix == "[@]" || null suffix && not quoted && isNativeZsh params
                && not (zshMayChangeExpansionAt params loop))
        [binding@(T_Assignment _ Assign _ [] (T_Array _ entries))] <- return $ writesOf loop name
        at <- tablePosition loop
        before <- tablePosition binding
        readAt <- tablePosition expr
        guard $ before < at && tableVisible binding loop
            && name `S.notMember` associativeTables && all (not . possiblyUnset) [name, row]
            && not (opaqueWriteBefore loop before readAt)
        return (getId binding, (tableScope loop, at, entries))
    tableRead _ = Nothing
    associativeTables = S.fromList $ getAssociativeArrays t
    tableUnsets = [getLiteralString arg | node <- tokens,
                    (_, args) <- maybeToList (zshRunning ["unset"] node), arg <- args]
    dynamicUnset = any (maybe True (\arg -> "-" `isPrefixOf` arg && 'm' `elem` arg)) tableUnsets
    unsetTableNames = S.fromList (catMaybes tableUnsets)
    possiblyUnset name = dynamicUnset || S.member name unsetTableNames
    writesOf node name = [binding | (_, binding, value) <- sitesOf node name, writesValue value]
    sitesOf node name = Map.findWithDefault [] (tableScope node, name) tableWrites
    tableOperand (T_NormalWord _ [T_DollarBraced _ _ value]) = Just (False, value)
    tableOperand (T_NormalWord _ [T_DoubleQuoted _ [T_DollarBraced _ _ value]]) = Just (True, value)
    tableOperand _ = Nothing

    -- eval and source can change local bindings without a visible assignment.
    opaqueWrites = Map.fromListWith S.union
        [ (tableScope node, S.singleton pos)
        | node <- tokens, opaqueTableCommand node, Just pos <- [tablePosition node] ]
    opaqueTableCommand T_SourceCommand {} = True
    opaqueTableCommand node = isJust $ zshRunning ["eval", "source", "."] node
    opaqueWriteBefore node start end = fromMaybe False $ do
        positions <- Map.lookup (tableScope node) opaqueWrites
        next <- S.lookupGT start positions
        return $ next < end

    -- An unflagged declaration can retain attributes from an earlier one.
    altersScalar (base@T_SimpleCommand {}, _, _) = case getCommandName base of
        Just name | name `elem` ["readonly", "integer", "float"] -> True
        Just name | name `elem` ["local", "typeset", "private", "declare"] ->
            any (not . null . snd) (getAllFlags base)
        _ -> False
    altersScalar _ = False
    tablePath = NE.toList . getPath (parentMap params)
    isFor T_ForIn {} = True
    isFor _ = False
    isTableStatement T_Pipeline {} = True
    isTableStatement _ = False
    tableVisible binding loop =
        case dropWhile (not . isTableStatement) (tablePath binding) of
            T_Pipeline _ [] [T_Redirecting _ [] cmd] : holder : _
                | tableList holder && declarative cmd ->
                    any ((== getId holder) . getId) $ tablePath loop
            _ -> False
    tableList T_Script {} = True
    tableList T_BraceGroup {} = True
    tableList _ = False
    declarative (T_SimpleCommand _ _ []) = True
    declarative cmd = getCommandName cmd `elem` map Just ["local", "typeset", "private", "declare", "readonly"]

    indirectRow expr body = case body of
        T_NormalWord _ [T_Literal _ "(P)", value] -> finalFieldOf value
        _ -> do
            temp <- stripPrefix "(P)" =<< getLiteralString body
            guard $ isVariableName temp
            statement <- find isTableStatement $ tablePath expr
            earlier <- Map.lookup (getId statement) (zshPriorStatements params)
            binding@(T_Assignment _ Assign target [] value) <- singleAssignment earlier
            guard $ target == temp && not (possiblyUnset temp)
                && all (keepsTemporary statement binding) (sitesOf expr temp)
            [part] <- return $ getWordParts value
            finalFieldOf part
    keepsTemporary statement binding site@(_, other, datum) =
        getId other == getId binding
        || not (altersScalar site)
            && (not (writesValue datum) || not (isParentOf (parentMap params) statement other))
    -- name=value, or an unshadowed declaration with one unflagged operand.
    singleAssignment statement = case statement of
        T_Pipeline _ [] [T_Redirecting _ [] (T_SimpleCommand _ [binding@T_Assignment {}] [])] ->
            Just binding
        T_Pipeline _ [] [T_Redirecting _ [] (T_SimpleCommand _ [] [command, binding@T_Assignment {}])]
            | Just name <- getLiteralString command
            , name `elem` ["local", "typeset", "private", "declare"]
            , name `S.notMember` definedNames params
            , name `notElem` zshOtherFunctionNames params -> Just binding
        _ -> Nothing
    finalFieldOf (T_DollarBraced _ True body) = do
        (row, "##*:") <- span isVariableChar <$> getLiteralString body
        guard $ isVariableName row
        return row
    finalFieldOf _ = Nothing

    wordsIn x = mapMaybe getLiteralString $ case x of
        T_SimpleCommand _ _ (cmd:args) | not $ isDeclarationOrOutput cmd -> args
        T_Array _ elements -> elements
        T_IndexedElement _ indices _ -> indices
        T_ForIn _ _ list _ -> list
        _ -> []
    isDeclarationOrOutput cmd = getLiteralString cmd `elem` map Just
        ["local", "private", "typeset", "declare", "integer", "float", "readonly", "export", "unset", "set", "read", "echo", "print", "printf"]
    computedWords = nub $ concatMap computedIn tokens
    computedIn x = case x of
        T_NormalWord _ [T_DoubleQuoted _ parts] -> computedFrom parts
        T_NormalWord _ parts -> computedFrom parts
        _ -> []
    computedFrom parts = case parts of
        [T_Literal _ a, T_DollarBraced {}] -> affixes a ""
        [T_DollarBraced {}, T_Literal _ b] -> affixes "" b
        [T_Literal _ a, T_DollarBraced {}, T_Literal _ b] -> affixes a b
        _ -> []
    affixes a b = [(a, b) | all isVariableChar (a ++ b), length (a ++ b) > 3]
    fits name (a, b) = a `isPrefixOf` name && b `isSuffixOf` name && length name > length a + length b

    stripSuffix = takeWhile isVariableChar
    defaultMap = Map.fromList $ zip (shellInternalVariables params ++ deferredReads) $ repeat ()
    deferredReads
        | shellType params == Zsh = zshDeferredReads params t readNames
        | otherwise = []

-- zsh: signs that a file isn't a script on its own. It loads or calls something
-- from elsewhere, or its code is the body of an autoloaded function.
zshNeedsOthers params x =
    case x of
        T_SourceCommand {} -> True
        T_SimpleCommand {} -> fromMaybe False $ do
            name <- getCommandName x
            return $ name `elem` ["source", ".", "autoload", "ztr"]
                || (take 1 name `elem` ["_", ".", "+"] && any isAlpha (take 1 $ drop 1 name) || "::" `isInfixOf` name)
                    && not (S.member name $ definedNames params)
        _ -> False
zshIsBodySign params x =
    case x of
        T_SimpleCommand _ _ (_:args) | not $ isInZshFunction params x ->
            let words = mapMaybe getLiteralString args
                flags = concat [drop 1 w | w <- words, "-" `isPrefixOf` w]
            in case fromMaybe "" $ getCommandName x of
                "emulate" -> 'L' `elem` flags
                "setopt" -> any ((== "localoptions") . map toLower . filter (/= '_')) words
                name -> name `elem` ["local", "private"]
        _ -> False
isInZshFunction params x = any isFunction . NE.toList $ getPath (parentMap params) x

-- These consumers evaluate their code later, when the same names can be
-- supplied by the framework. Count the reads for SC2034's unused test.
ztrCodeArg t = do
    cmd : subcommand : code : _ <- getCommandArgv t
    guard $ getLiteralString cmd == Just "ztr" && getLiteralString subcommand == Just "test"
    return code

-- These extra references are used only by SC2034.
zshDeferredReads params root directReads =
    S.toList $ followTies (directReads `S.union` S.fromList deferred) `S.difference` directReads
  where
    completionSpecs = zshCompletionSpecs params True
    tokens = execWriter $ doAnalysis (tell . (:[])) root
    -- Specs repeat a lot, so each piece of code is only parsed once
    deferred = promptPieceReads ++ concatMap readsAt tokens
        ++ concatMap codeReads (S.toList . S.fromList $ concatMap codeAt tokens)

    codeAt t@T_SimpleCommand {} =
        let (actions, guards) = completionSpecs t
        in concatMap actionCode actions ++ guards ++ commandCode t
    -- A guard can be stored in a nested spec array. Don't evaluate examples
    -- that only reach an output command.
    codeAt word@(T_NormalWord _ [T_Literal _ "-", T_SingleQuoted _ code])
        | usesCompletion && "((" `isPrefixOf` code && not (isDisplayText word)
        , any isArray (NE.tail $ getPath (parentMap params) word)
            || maybe False isCompletionCommand (getClosestCommand (parentMap params) word) = [code]
    codeAt word = qualifierCode word ++ concatMap actionCode (actionsIn word)
    isArray T_Array {} = True
    isArray _ = False

    -- Read the action field, rather than any colon-delimited substring in
    -- the spec's help or in a word formatted for display.
    actionsIn word@(T_NormalWord _ parts)
        | usesCompletion && any isQuoted parts && not (isDisplayText word)
        , let text = getLiteralStringDef "\0" word
        , isSpecPrefix text || startsWithBraceChoice parts
        , Just action <- specFragmentAction text, callsHelper action = [action]
    actionsIn _ = []
    startsWithBraceChoice (T_BraceExpansion _ options:_) =
        all (maybe False ("-" `isPrefixOf`) . getLiteralString) options
    startsWithBraceChoice _ = False
    specFragmentAction text =
        listToMaybe $ mapMaybe (\syntax -> zshSpecActionText syntax text) syntaxes
      where
        syntaxes = if ":" `isPrefixOf` text then ["_regex_arguments", "_arguments"] else ["_arguments"]
    isSpecPrefix (first:_) = first `elem` "-+([*:0123456789"
    isSpecPrefix _ = False

    readsAt t@T_SimpleCommand {} =
        concatMap actionReads (fst $ completionSpecs t) ++ commandReads t ++ labelReads t ++ helperReads t
    -- Code in quotes that's kept for later, as in cpp='prefix=( $cmd )',
    -- title='$cmd[1]' or "(( \$#x ))". Text in words, like 'Set by $name', isn't
    -- code, what's printed right away is shown as it is, the specs of
    -- completion functions are read above, and the $name in code for awk and
    -- the like isn't the shell's.
    readsAt t@(T_SingleQuoted _ s) = laterReads t s
    readsAt t@(T_DollarSingleQuoted _ s) = laterReads t s
    readsAt t@(T_DoubleQuoted _ parts)
        | any hasDollar parts = laterReads t $ concatMap literalPart parts
    readsAt word@T_NormalWord {} = concatMap actionReads $ actionsIn word
    readsAt (T_DollarBraced _ _ body) =
        let text = getGlobOrLiteralString body
            widthReads = case text of
                Just ('(':flags) ->
                    concat [arithmeticNames width | (flag, width:_) <- fst $ zshFlagsWithArguments flags, flag `elem` "lrI"]
                _ -> []
            evaluated = case concat $ oversimplify body of
                '(':flags | 'e' `elem` zshFlagLetters flags -> zshDeferredParameterNames $ filter (/= '\\') flags
                _ -> []
        in widthReads ++ evaluated ++ zshArrayOperand body
    readsAt (TC_Binary _ DoubleBracket op lhs rhs)
        | op `elem` ["-eq", "-ne", "-lt", "-le", "-gt", "-ge"] =
            concatMap (maybe [] arithmeticNames . getGlobOrLiteralString) [lhs, rhs]
    readsAt assignment@(T_Assignment _ _ name [] value)
        | name `elem` ["PROMPT", "RPROMPT", "RPS1", "PROMPT2", "PROMPT3", "PROMPT4", "RPROMPT2", "RPS2", "SPROMPT"]
            || "POWERLEVEL9K_" `isPrefixOf` name && "_CONTENT_EXPANSION" `isSuffixOf` name =
            maybe [] zshDeferredParameterNames (getLiteralString value)
        | S.member (scope assignment, name) integerNames =
            maybe [] arithmeticNames (getGlobOrLiteralString value)
    readsAt _ = []

    -- The parser uses T_Extglob for ordinary groups as well. Require a
    -- trailing qualifier in a filename-generation position and a matched
    -- delimiter around the literal code. Parse the code with other fragments.
    qualifierCode word@(T_NormalWord _ parts) = case reverse parts of
        T_Extglob _ prefix [T_NormalWord _ body]:_
            | prefix `elem` ["", "*", "?"]
            , Just (explicit, code) <- qualifierBody body
            , not (globDisabled || isZshNoglobbed params word)
            , if explicit then hasZshExtendedGlob params && not extendedDisabled else not bareDisabled
            , filenameExpansion word -> [code]
        _ -> []
    qualifierCode _ = []
    qualifierBody body = do
        let (opening, quoted) = span isUnquotedQualifierPart body
        before <- concat <$> mapM getGlobOrLiteralString opening
        codePart:closing <- return quoted
        guard $ isQuoted codePart
        code <- getLiteralString codePart
        after <- concat <$> mapM unquotedQualifierText closing
        let (explicit, start) = case stripPrefix "#q" before of
                Just flags -> (True, flags)
                Nothing -> (False, before)
        [open] <- stripPrefix "e" (dropWhile simpleQualifier start)
        let close = fromMaybe open $ lookup open [('(', ')'), ('[', ']'), ('{', '}'), ('<', '>')]
        rest <- stripPrefix [close] after
        guard $ not (isAlphaNum open || isSpace open) && all simpleQualifier rest
        return (explicit, code)
    simpleQualifier c = c `elem` "ND.@/F*^-"
    unquotedQualifierText part
        | isUnquotedQualifierPart part = getGlobOrLiteralString part
        | otherwise = Nothing
    isUnquotedQualifierPart T_Literal {} = True
    isUnquotedQualifierPart T_Glob {} = True
    isUnquotedQualifierPart _ = False
    filenameExpansion word = case NE.tail $ getPath (parentMap params) word of
        T_SimpleCommand {} : _ -> True
        T_Array {} : _ -> True
        T_ForIn _ _ arguments _ : _ -> any ((== getId word) . getId) arguments
        _ -> False
    globDisabled = hasNoglob params || any (`elem` allOptionChanges)
        [ZshUnsetOption "glob", ZshGlobFlag 'F' True]
        || ZshSetOption "shoptionletters" `elem` allOptionChanges && ZshGlobFlag 'f' True `elem` allOptionChanges
    bareDisabled = any (`elem` allOptionChanges) $
        [ZshUnsetOption "bareglobqual", ZshSetOption "kshglob"]
        ++ map ZshEmulate ["sh", "ksh", "csh"]
    extendedDisabled = ZshUnsetOption "extendedglob" `elem` allOptionChanges

    callsHelper action =
        case words action of
            command:_:_ -> command == "compadd" || "_" `isPrefixOf` command
            _ -> False

    isQuoted x = case x of
        T_SingleQuoted {} -> True
        T_DoubleQuoted {} -> True
        _ -> False
    laterReads t s
        | (looksLikeCode s || usesCompletion && looksLikeSpec s) && not (isDisplayText t) = zshDeferredParameterNames s
        | otherwise = []
    looksLikeCode s =
        let text = dropWhile isSpace s
            (name, rest) = span isVariableChar text
        in isVariableName name && "=" `isPrefixOf` rest
            || any (`isPrefixOf` text) ["$(", "((", "[[", "{ ", "eval ", "exec "]
            || compoundStart name rest
            || text `matches` storedParameter
    -- Require a control word as well as a leading keyword. A semicolon
    -- inside prose beginning with "if" doesn't establish a command.
    compoundStart name rest =
        ";" `isInfixOf` rest && case name of
            "if" -> "then" `elem` words rest
            "case" -> "in" `elem` words rest
            _ -> name `elem` ["for", "while", "until"] && "do" `elem` words rest

    -- Only a parameter with explicit expansion syntax, as in $cmd[1]:t.
    storedParameter = mkRegex "^\\$([a-zA-Z_][a-zA-Z_0-9]*(\\[[^]]+\\](:[a-z])*|(:[a-z])+)|\\{[a-zA-Z_][a-zA-Z_0-9]*\\})$"
    -- Recognize a field structure, a leading option-exclusion group, or a
    -- known completion action. Punctuation alone also occurs in ordinary data.
    looksLikeSpec s =
        let text = dropWhile isSpace s
        in (isSpecPrefix text && isJust (specFragmentAction text))
            || text `matches` exclusionPrefix
            || case words text of
                name:_:_ -> name `elem` ["_files", "_path_files", "_multi_parts", "_alternative", "_describe", "compadd"]
                _ -> False
    exclusionPrefix = mkRegex "^\\$\\{[a-zA-Z_][a-zA-Z_0-9]*\\[[^]]+\\]\\}\\(-"
    isDisplayText t = isPrinted t || isOnlyPrintedLater t

    -- Follow templates copied into the prompt. A local value read when the
    -- prompt is built can have gone out of scope by the time it is displayed.
    promptPieceReads = do
        ((_, slot), [assignment@(T_Assignment _ Assign _ [] value)]) <- Map.assocs promptWrites
        guard $ promptCanSubstitute && not (mayUnsetAny || S.member slot unsetPromptSlots)
        let path = takeWhile (not . promptScope) $ NE.tail $ getPath (parentMap params) assignment
        guard $ all straightPromptNode path
        statement <- maybeToList $ find isPromptPipeline path
        let copied = S.fromList (copiedParameters value) `S.difference` unsetPieces
        let laterChanges = any opaquePromptWrite $
                unfoldr (adjacent (zshNextStatements params)) statement
        piece <- S.toList $ reachingPieces copied statement
        guard $ not laterChanges
        name <- S.toList $ Map.findWithDefault S.empty piece pieceReads
        guard $ not (S.member name scopedWrites || S.member name unsetPieces)
        return name

    promptCanSubstitute =
        ZshUnsetOption "promptsubst" `notElem` allOptionChanges
            && fromMaybe (not $ hasShebang root) (listToMaybe $ reverse rootPromptState)
    allOptionChanges = zshScriptOptionChanges root ++ zshOptionsInCommands root
    rootPromptState = mapMaybe promptState $ zshScriptOptionChanges root
        ++ concatMap optionChanges (concatMap zshUnconditionalCommands topStatements)
    optionChanges = zshCommandOptionChangesIn (zshMayRunCommandBuiltin root)
    topStatements = concat $ getCommandSequences root
    promptState (ZshSetOption "promptsubst") = Just True
    promptState (ZshUnsetOption "promptsubst") = Just False
    promptState (ZshEmulate _) = Just False
    promptState _ = Nothing

    writes = [(name, place) | Assignment (_, place, name, _) <- variableFlow params]
    promptWrites = Map.fromListWith (++)
        [ ((scope place, slot), [place]) | (name, place) <- writes, slot <- maybeToList (promptSlot name) ]
    promptSlot name = case name of
        "PS1" -> Just "PROMPT"
        "PS2" -> Just "PROMPT2"
        "PS3" -> Just "PROMPT3"
        "PS4" -> Just "PROMPT4"
        "RPS1" -> Just "RPROMPT"
        "RPS2" -> Just "RPROMPT2"
        _ | name `elem` ["PROMPT", "RPROMPT", "PROMPT2", "PROMPT3", "PROMPT4", "RPROMPT2", "SPROMPT"] -> Just name
        _ -> Nothing
    pieceReads = Map.fromListWith S.intersection
        [ (name, referencesInPiece place) | (name, place) <- writes ]
    scopedWrites = S.fromList [name | (name, place) <- writes, scope place /= scriptScope]
    scriptScope = Just $ getId $ withoutAnnotation root
    withoutAnnotation (T_Annotation _ _ inner) = withoutAnnotation inner
    withoutAnnotation node = node
    unsetWords =
        [ getLiteralString arg | node <- tokens, (_, args) <- maybeToList (zshRunning ["unset"] node), arg <- args ]
    mayUnsetAny = any (maybe True (\s -> "-" `isPrefixOf` s && 'm' `elem` s)) unsetWords
    unsetPieces = S.fromList $ catMaybes unsetWords
    unsetPromptSlots = S.fromList $ mapMaybe promptSlot $ catMaybes unsetWords
    promptScope node = isFunctionOrAnonymous node || case node of
        T_Script {} -> True
        _ -> False
    straightPromptNode node = case node of
        T_SimpleCommand _ _ [] -> True
        T_Redirecting _ [] _ -> True
        T_Pipeline _ [] [_] -> True
        T_BraceGroup {} -> True
        T_Annotation {} -> True
        _ -> False

    isPromptPipeline T_Pipeline {} = True
    isPromptPipeline _ = False
    adjacent index node = do
        step <- Map.lookup (getId node) index
        return (step, step)
    reachingPieces wanted statement
        | S.null wanted = S.empty
        | Just (earlier, _) <- adjacent (zshPriorStatements params) statement
        , not (opaquePromptWrite earlier) =
            let found = S.intersection wanted (definitePieces earlier)
            in S.union found $ reachingPieces (wanted `S.difference` found) earlier
        | otherwise = S.empty

    -- Calls may write into their caller's dynamic scope. An opaque write
    -- between the piece and its use makes the earlier template uncertain.
    opaquePromptWrite = any opaque . zshCurrentShellTokens
    opaque T_SourceCommand {} = True
    opaque (T_SimpleCommand _ _ words) = any mayWrite (zshNamedCommands words)
    opaque _ = False
    mayWrite (Nothing, _) = True
    mayWrite (Just name, args) =
        name `elem` ["eval", ".", "source"] || S.member name (definedNames params)
            || name `elem` ["read", "getln", "vared"] && any (isNothing . getLiteralString) args

    referencesInPiece (T_Assignment _ Assign _ [] (T_NormalWord _ [T_SingleQuoted _ text])) =
        S.fromList $ zshDeferredParameterNames $ withoutOpenName text
    referencesInPiece _ = S.empty
    -- A later literal can extend a trailing unbraced name, as in "$piece"x.
    withoutOpenName text = case span isVariableChar (reverse text) of
        (_:_, '$':prefix) -> reverse prefix
        _ -> text

    definitePieces node = case node of
        T_Pipeline _ [] [command] -> definitePieces command
        T_Redirecting _ [] command -> definitePieces command
        T_Annotation _ _ command -> definitePieces command
        T_IfExpression _ arms otherwiseBody ->
            foldl' S.intersection (piecesIn otherwiseBody) (map (piecesIn . snd) arms)
        T_SimpleCommand _ bindings argv
            | null argv || plainDeclaration argv ->
                S.fromList [name | piece@(T_Assignment _ Assign name [] _) <- bindings ++ argv
                                 , not $ S.null (referencesInPiece piece)]
        _ -> S.empty
    piecesIn = S.unions . map definitePieces
    plainDeclaration (name:args) =
        getLiteralString name `elem` [Just "local", Just "typeset", Just "declare"]
            && all isPlainBinding args
    plainDeclaration _ = False
    isPlainBinding T_Assignment {} = True
    isPlainBinding t = maybe False isVariableName (getLiteralString t)

    copiedParameters node = case node of
        T_DollarBraced _ _ body -> maybeToList $ plainParameter body
        T_NormalWord _ parts -> copiedParts parts
        T_DoubleQuoted _ parts -> copiedParts parts
        T_DollarExpansion _ [T_Pipeline _ [] [T_Redirecting _ [] (T_SimpleCommand _ [] (cmd:fmt:args))]]
            | getLiteralString cmd == Just "printf", not (S.member "printf" (definedNames params))
            , Just format <- getLiteralString fmt
            , Just fields@(_:_) <- printfStringFields format ->
                copiedParts $ stringArguments (cycle fields) (takeWhile onePrintfArgument args)
        _ -> []
    plainParameter body = do
        name <- getLiteralString body
        guard $ isVariableName name
        return name

    copiedParts parts
        | any (maybe False ("\\" `isSuffixOf`) . getLiteralString) parts = []
        | otherwise = concatMap copiedParameters parts

    -- Quoted "$@" or a split/array modifier can shift later argument slots.
    -- Only follow arguments whose position in the format is established.
    onePrintfArgument word = isJust (getLiteralString word) || case word of
        T_NormalWord _ parts -> all fixedWordPart parts
        _ -> False
    fixedWordPart (T_DoubleQuoted _ parts) = all fixedQuotedPart parts
    fixedWordPart part = isJust $ getLiteralString part
    fixedQuotedPart (T_DollarBraced _ _ body) = isJust $ plainParameter body
    fixedQuotedPart T_DollarArithmetic {} = True
    fixedQuotedPart T_DollarExpansion {} = True
    fixedQuotedPart T_Backticked {} = True
    fixedQuotedPart part = isJust $ getLiteralString part

    stringArguments (arity:fields) args = case drop (arity - 1) args of
        value:rest -> value : stringArguments fields rest
        [] -> []
    stringArguments [] _ = []

    -- Each supported field consumes its string and, for *, a width operand.
    -- %% consumes nothing. Precision and other conversions can change data.
    printfStringFields [] = Just []
    printfStringFields ('%':'%':rest) = printfStringFields rest
    printfStringFields ('%':rest) = case dropWhile (== '-') rest of
        '*':'s':more -> (2:) <$> printfStringFields more
        field | 's':more <- dropWhile (`elem` "0123456789") field ->
            (1:) <$> printfStringFields more
        _ -> Nothing
    printfStringFields ('\\':c:rest) | c `elem` "abefnrtv" = printfStringFields rest
    printfStringFields ('\\':_) = Nothing
    printfStringFields (_:rest) = printfStringFields rest

    isOnlyPrintedLater t =
        case dropWhile isWord $ NE.toList $ getPath (parentMap params) t of
            assignment@(T_Assignment _ _ name [] _):_ -> Map.lookup (scope assignment, name) printedUses == Just True
            _ -> False
    isWord x = case x of
        T_NormalWord {} -> True
        T_SingleQuoted {} -> True
        T_DoubleQuoted {} -> True
        T_DollarSingleQuoted {} -> True
        T_Array {} -> True
        T_IndexedElement {} -> True
        _ -> False
    printedUses = Map.fromListWith (&&)
        [ ((scope t, name), isOutputCommand t)
        | Reference (_, t@T_DollarBraced {}, name) <- variableFlow params ]
    isOutputCommand = commandSatisfies (`elem` ["echo", "print", "printf", "_message"])
    isPrinted = commandSatisfies showsOrOther
    commandSatisfies test t = fromMaybe False $ do
        cmd <- getClosestCommand (parentMap params) t
        let direct = zshCommandWords cmd >>= listToMaybe >>= getLiteralString
        return $ any test $ catMaybes [getCommandBasename cmd, basename <$> direct]
    showsOrOther name =
        name `elem` ["echo", "print", "printf", "_message", "_arguments", "_values", "_alternative", "_regex_arguments", "_regex_words",
                     "sed", "grep", "egrep", "fgrep", "rg", "jq", "yq", "ruby", "node", "osascript",
                     "cat", "cd", "cp", "mkdir", "mv", "rm", "touch"]
            || "awk" `isSuffixOf` name || any (`isPrefixOf` name) ["perl", "python"]
    hasDollar x = case x of
        T_Literal _ s -> '$' `elem` s
        _ -> False
    literalPart x = case x of
        T_Literal _ s -> s
        _ -> " "

    -- Functions of the completion system, rather than some `_log` of the script's own
    isCompletionCommand x = maybe False isCompletionName $ getCommandName x
    isCompletionName name = name == "compadd" || "_" `isPrefixOf` name && not (S.member name $ definedNames params)
    usesCompletion = any completes tokens
    completes x = case x of
        T_SimpleCommand {} -> isCompletionCommand x
        _ -> False

    -- _wanted and the like may follow another command or an option that's in a
    -- variable, as in `_main_complete - '' _wanted tag expl descr`
    labelReads (T_SimpleCommand _ _ argv) =
        case map getLiteralString argv of
            Just first:args | isCompletionName first -> labels $ dropWhile (`notElem` map Just zshLabelHelpers) (Just first:args)
            _ | modifier:rest <- argv, optionalSequence modifier -> labels $ map getLiteralString rest
            words -> labels $ dropWhile (`elem` map Just zshPrecommandModifiers) words
      where
        labels (Just helper:args) | helper `elem` zshLabelHelpers =
            filter isVariableName . catMaybes $ case skipOptions args of
                Nothing:rest -> take 2 rest
                _:rest -> take 1 rest
                [] -> []
        labels _ = []
        skipOptions args = case args of
            Just "-C":_:rest -> skipOptions rest
            Just ('-':_):rest -> skipOptions rest
            _ -> args
    labelReads _ = []
    optionalSequence (T_NormalWord _ [T_DollarBraced _ True body]) =
        case break (== ':') $ getLiteralStringDef "\0" body of
            (prefix, ":+_sequence") -> prefix == "\0" || isVariableName prefix
            _ -> False
    optionalSequence _ = False

    -- A completion wrapper can forward options from a whole local array.
    -- An element expansion or an array with the same name elsewhere isn't it.
    helperReads t@(T_SimpleCommand _ _ (_:args))
        | isCompletionCommand t && getCommandName t /= Just "compadd" =
            refs options ++ concatMap refs [words | arg <- options, Just words <- arrayValues t arg]
      where
        options = takeWhile ((/= Just "--") . getLiteralString) args
        refs args =
            [ name | (Just flag, Just name) <- zip literals (drop 1 literals)
                   , flag `elem` ["-F", "-W", "-A", "-O", "-d", "-ld", "-a", "-k"], isVariableName name ]
          where literals = takeWhile (/= Just "--") $ map getLiteralString args
    helperReads _ = []

    commandReads node = fromMaybe [] $ do
        cmd:args <- zshCommandWords node
        name <- getLiteralString cmd
        return $ completionNames (optionWords node) name args
            ++ case name of
                "sysread" -> maybe [] sysreadIndex (listToMaybe $ reverse args)
                "VCS_INFO_set-patch-format" -> filter isVariableName $ mapMaybe getLiteralString
                    (take 4 args ++ take 1 (drop 5 args) ++ drop 6 args)
                _ -> []

    commandCode node = fromMaybe [] $ do
        cmd:args <- zshCommandWords node
        name <- getLiteralString cmd
        return $ case name of
            "eval" -> maybe (codeOperands args) (:[]) $ storedCode node args
            "trap" -> codeOperands (take 1 args)
            "sched" -> codeOperands (drop 1 args)
            "zstyle" -> case args of
                opt:_:_:code:_ | getLiteralString opt == Just "-e" -> codeOperands [code]
                _ -> []
            "ztr" -> maybe [] (codeOperands . (:[])) (ztrCodeArg node)
            _ -> []

    -- A literal code operand may contain single quotes, ANSI-C quotes or
    -- dollars escaped for the outer shell in a double-quoted word.
    codeOperands args = maybe [] ((:[]) . unwords) (mapM literalCode args)
    literalCode = getLiteralStringExt $ \t -> case t of
        T_DollarBraced {} -> Just "\0"
        _ -> Nothing

    -- A whole variable passed to eval can be a script template. Require one
    -- literal assignment in the same scope, immediately before the call.
    storedCode node [arg] = do
        [T_DollarBraced _ _ body] <- return $ getWordParts arg
        name <- getLiteralString body
        [(assignment, value)] <- Map.lookup (scope node, name) templateAssignments
        guard $ assignmentPrecedes assignment node
        getLiteralString value
    storedCode _ _ = Nothing
    templateAssignments = Map.fromListWith (++)
        [ ((scope assignment, name), [(assignment, value)])
        | Assignment (_, assignment@(T_Assignment _ Assign _ [] value), name, _) <- variableFlow params ]
    assignmentPrecedes assignment node =
        let path = NE.toList $ getPath (parentMap params) node
            assignmentParents = map getId . NE.toList $ getPath (parentMap params) assignment
        in any (\prev -> getId prev `elem` assignmentParents && isLoneAssignment prev)
            $ mapMaybe (\x -> Map.lookup (getId x) previousStatements) path
    previousStatements = Map.fromList [(getId next, prev) | (prev, next) <- adjacentStatements root]
    isLoneAssignment (T_Pipeline _ [] [T_Redirecting _ [] (T_SimpleCommand _ [_] [])]) = True
    isLoneAssignment _ = False

    actionCode action
        | Just code <- bracedAction action = [code]
        | callsHelper action = [action]
        | otherwise = []
    actionReads action
        | isJust $ bracedAction action = []
        | otherwise = zshDeferredParameterNames action ++
            -- Also when it can't be parsed, as with a variable for options
            [ name | callsHelper action, let rest = words action, (flag, name) <- zip rest (drop 1 rest)
                   , flag `elem` ["-F", "-W", "-A", "-O", "-d", "-ld", "-a", "-k"], isVariableName name ]

    completionNames expandOptions name args
        | name == "_wanted" || name == "_requested" =
            case drop 3 (skipZshLabelOptions (getLiteralStringDef "") args) of
                target:rest -> maybe [] (\c -> completionNames expandOptions c rest) (getLiteralString target)
                _ -> []
        | name == "_sequence", target:rest <- args =
            maybe [] (\c -> completionNames expandOptions c rest) (getLiteralString target)
        | otherwise =
            let literals = map getLiteralString args
                withOptions = concatMap expandOptions args
            in filter isVariableName $ case name of
                "compadd" -> zshCompaddNames False $ map (fromMaybe "") withOptions
                "_files" -> optionOperand "-W" literals
                "_path_files" -> optionOperand "-W" literals
                "_canonical_paths" -> optionOperand "-A" literals
                "_multi_parts" -> arrayAtEnd literals
                "_sep_parts" -> arrayAtEnd literals
                "__git_commits" -> [opts | opt <- optionOperand "-O" literals, ':':opts <- [dropWhile (/= ':') opt]]
                _ -> []
    arrayAtEnd args = case reverse args of
        Just name:_:_ -> [name]
        _ -> []
    optionOperand flag args = case args of
        Just "--":_ -> []
        Just x:y:rest | x == flag -> maybeToList y ++ optionOperand flag rest
        Just x:_:rest | x `elem` ["-g", "-F", "-P", "-S", "-p", "-s", "-M", "-J", "-V", "-X", "-x", "-d"] ->
            optionOperand flag rest
        _:rest -> optionOperand flag rest
        [] -> []
    -- Expand a local, literal option array only when used as an argument and
    -- only when all assignments to that array agree on its contents.
    optionWords cmd arg =
        case mapM (>>= mapM getLiteralString) (arrayValues cmd arg) of
            Just (words:rest) | all (== words) rest, not (null words) -> map Just words
            _ -> [getLiteralString arg]
    arrayValues = zshSpecArrayValues params False
    scope = zshCodeScope params

    integerNames = S.fromList
        [ (scope base, name)
        | Assignment (base@T_SimpleCommand {}, _, name, _) <- variableFlow params
        , let command = getCommandName base
        , command == Just "integer"
            || command `elem` map Just ["local", "typeset", "declare"] && "i" `elem` map snd (getAllFlags base) ]
    arithmeticNames = zshArithmeticNames . filter (not . isSpace)
    sysreadIndex word = fromMaybe [] $ do
        text <- getLiteralString word
        let (array, index) = span isVariableChar text
        '[':rest <- return index
        ']':expr <- return (reverse rest)
        guard $ isVariableName array && isZshIndexedNameAt params word array && array `notElem` associativeArrays
        return $ arithmeticNames (reverse expr)
    associativeArrays = getAssociativeArrays root

    tieGraph = Map.fromListWith (++) $ concatMap tiedNames tokens
    tiedNames t = fromMaybe [] $ do
        cmd:args <- zshCommandWords t
        guard $ getLiteralString cmd == Just "typeset"
        let (flags, operands) = span isFlag args
        guard $ "-T" `elem` mapMaybe getLiteralString flags
        scalar:array:_ <- return operands
        a <- parameterName scalar
        b <- parameterName array
        return [(a, [b]), (b, [a])]
    parameterName (T_Assignment _ _ name [] _) = Just name
    parameterName arg = do
        name <- getLiteralString arg
        guard $ isVariableName name
        return name
    followTies seen = walk seen (filter (`S.member` seen) (Map.keys tieGraph))
      where
        walk visited [] = visited
        walk visited (name:rest) =
            let next = filter (`S.notMember` visited) $ Map.findWithDefault [] name tieGraph
            in walk (foldr S.insert visited next) (next ++ rest)

    codeReads code = fromMaybe [] $ do
        script <- parseZshFragment code
        let parents = getParentTree script
            readsFrom node =
                [name | (_, _, name) <- getReferencedVariables parents node]
                ++ (case node of
                    T_DollarBraced _ _ body -> zshDeferredParameterNames ("${" ++ concat (oversimplify body) ++ "}")
                    _ -> [])
                ++ fromMaybe [] (do
                    cmd:args <- zshCommandWords node
                    command <- getLiteralString cmd
                    -- These tokens belong to a different parse. The outer
                    -- script's token IDs and array scopes don't apply.
                    return $ completionNames ((:[]) . getLiteralString) command args ++
                        [name | command `elem` (["_describe", "_arguments", "_values", "_alternative"] ++ zshLabelHelpers),
                                name <- zshCompletionArrayNames node])
        return $ execWriter $ doAnalysis (tell . readsFrom) script

zshCommandWords t = do
    argv <- getCommandArgv t
    return $ dropWhile ((`elem` zshPrecommandModifiers) . getLiteralStringDef "") argv

-- The spec action and regex guard slots are executable. A consumer may
-- receive an inline spec or a same-scope array of specs.
zshCompletionSpecs params allowUnknownWrapper = specsAt
  where
    arrayValues = zshSpecArrayValues params True
    specsAt node = fromMaybe ([], []) $ do
        cmd:args <- zshCommandWords node
        command <- getLiteralString cmd
        let syntax
                | "_regex_arguments" `isSuffixOf` command = "_regex_arguments"
                | "_arguments" `isSuffixOf` command = "_arguments"
                | otherwise = command
            known = syntax `elem` ["_arguments", "_values", "_alternative", "_regex_arguments", "_regex_words"]
        guard $ known || allowUnknownWrapper && "_" `isPrefixOf` command && not (S.member command $ definedNames params)
        let operands = specOperands syntax args
            specs = operands ++ concatMap (concat . catMaybes . arrayValues node) operands
            guards = [code | syntax == "_regex_arguments", word <- specs,
                             Just ('-':code@(_:_)) <- [getLiteralString word]]
            action word
                | known = specAction syntax word
                | getLiteralStringDef "\0" word `matches` wrapperSpec = specAction "_arguments" word
                | otherwise = Nothing
        return (mapMaybe action specs, guards)
    wrapperSpec = mkRegex "^(-|\\+)[^[:space:]]+\\[[^]]*\\]:"

    -- Only inspect the specs after descriptions and option operands.
    specOperands "_values" args = drop 1 $ skipOptions "Cw" ["-s", "-S", "-O"] args
    specOperands "_alternative" args = skipOptions "" ["-C", "-O"] args
    specOperands "_arguments" args = skipOptions "nswWCRS" ["-A", "-M", "-O"] args
    specOperands "_regex_words" args = drop 2 args
    specOperands _ args = args

    skipOptions bare valued args =
        case args of
            flag : _ : rest | getLiteralStringDef "" flag `elem` valued -> skipOptions bare valued rest
            flag : rest | Just ('-':letters@(_:_)) <- getLiteralString flag
                        , all (`elem` bare) letters -> skipOptions bare valued rest
            _ -> args

    specAction command word = do
        -- A brace expansion may vary an option name while leaving its action
        -- literal. A computed piece in the action itself is ambiguous.
        let text = getLiteralStringDef "\0" word
        guard $ command /= "_arguments" || startsArgumentsSpec word text
        zshSpecActionText command text
    startsArgumentsSpec word ('\0':_) =
        case getWordParts word of
            T_BraceExpansion _ alternatives : _ -> all isOptionAlternative alternatives
            _ -> False
    startsArgumentsSpec _ (first:_) = first `elem` "-+(*:0123456789"
    startsArgumentsSpec _ [] = False
    isOptionAlternative = maybe False ("-" `isPrefixOf`) . getLiteralString

zshSpecActionText :: String -> String -> Maybe String
zshSpecActionText command text = do
    fields <- if command == "_regex_arguments" then stripPrefix ":" text else Just text
    -- In -f[desc]:*pattern:message:action, skip the pattern.
    afterName <- afterField fields >>= \rest -> if "*" `isPrefixOf` rest then afterField rest else Just rest
    -- _arguments has 1::message:action. In _alternative's tag::action
    -- the empty field is the description.
    afterField $ if command == "_alternative" then afterName else fromMaybe afterName (stripPrefix ":" afterName)
  where
    afterField = go (0 :: Int)
      where
        go _ [] = Nothing
        go depth ('\\':_:rest) = go depth rest
        go depth ('[':rest) = go (depth + 1) rest
        go depth (']':rest) = go (max 0 (depth - 1)) rest
        go 0 (':':rest) = Just rest
        go depth (_:rest) = go depth rest

-- Follow whole-array expansions in the scope where the array is declared.
-- Keep unknown writes so option processing can reject an ambiguous array.
zshSpecArrayValues params allowFilter = values
  where
    assignments = Map.fromListWith (++)
        [ ((zshCodeScope params token, name), [arrayElements token])
        | Assignment (_, token, name, _) <- variableFlow params ]
    arrayElements (T_Assignment _ _ _ [] (T_Array _ elements)) = Just elements
    arrayElements _ = Nothing
    values command arg = fromMaybe [] $ do
        [T_DollarBraced _ _ body] <- return $ getWordParts arg
        text <- getGlobOrLiteralString body
        let (filtering, parameter) = case stripPrefix "(M)" text of
                Just rest | allowFilter -> (True, rest)
                _ -> (False, text)
            (name, suffix) = span isVariableChar parameter
        guard $ isVariableName name && (suffix `elem` ["", "[@]"] || filtering && ":#" `isPrefixOf` suffix)
        Map.lookup (zshCodeScope params command, name) assignments

zshCodeScope params = fmap getId . find isScope . NE.toList . getPath (parentMap params)
  where
    isScope T_Function {} = True
    isScope T_AnonymousFunction {} = True
    isScope T_Script {} = True
    isScope _ = False

bracedAction action = do
    '{':rest <- return $ dropWhile isSpace action
    '}':code <- return $ dropWhile isSpace $ reverse rest
    return $ reverse code

-- In these three operators the right operand is an array name. Parse only
-- the first modifier, so e.g. ${x:-text:^name} does not count as a read.
zshArrayOperand body =
    let text = concatMap part (getWordParts body)
        afterFlags = case text of
            '(':flags -> snd $ zshFlagsWithArguments flags
            _ -> text
        (parameter, rest) = case dropWhile (`elem` "=~^") afterFlags of
            '\0':suffix -> ("nested", suffix)
            value -> span isVariableChar value
    in case rest of
        ':':op:name | isVariableName parameter && op `elem` "|*^" && isVariableName name -> [name]
        _ -> []
  where
    part T_DollarBraced {} = "\0"
    part token = fromMaybe "\1" $ getGlobOrLiteralString token

-- Scan the interpolation syntax only inside a known template or spec. A
-- shell parser handles full code operands, including their quoting.
zshDeferredParameterNames = scan
  where
    scan ('\\':_:rest) = scan rest
    scan ('$':'{':'(':rest) =
        let (flags, after) = zshFlagsWithArguments (take 512 rest)
        in if null after
            then scan rest
            else concatMap (concatMap scan . snd) flags ++ readName (dropWhile isPrefix after)
                 ++ scan (drop 512 rest)
    scan ('$':'{':rest) = readName (dropWhile isPrefix rest)
    scan ('$':rest) = readName (dropWhile isPrefix rest)
    scan (_:rest) = scan rest
    scan [] = []

    isPrefix c = c `elem` "#+^=~"
    readName text =
        let (name, rest) = span isVariableChar text
        in if isVariableName name then name : scan rest else scan text

-- zsh's own variables, and globals from functions shipped with zsh, like
-- $fg from `colors` and $vcs_info_msg_0_ from vcs_info
shellInternalVariables params =
    if shellType params == Zsh
    then internalVariables ++ zshInternalVariables ++ zshBundledFunctionVariables ++ zshForeignVariables
    else internalVariables

prop_checkUnassignedReferences1 = verifyTree checkUnassignedReferences "echo $foo"
prop_checkUnassignedReferences2 = verifyNotTree checkUnassignedReferences "foo=hello; echo $foo"
prop_checkUnassignedReferences3 = verifyTree checkUnassignedReferences "MY_VALUE=3; echo $MYVALUE"
prop_checkUnassignedReferences4 = verifyNotTree checkUnassignedReferences "RANDOM2=foo; echo $RANDOM"
prop_checkUnassignedReferences5 = verifyNotTree checkUnassignedReferences "declare -A foo=([bar]=baz); echo ${foo[bar]}"
prop_checkUnassignedReferences6 = verifyNotTree checkUnassignedReferences "foo=..; echo ${foo-bar}"
prop_checkUnassignedReferencesZsh1 = verifyNotTree checkUnassignedReferences "#!/bin/zsh\necho $fg[red]$reset_color ${commands[git]} $BUFFER $vcs_info_msg_0_ $match"
prop_checkUnassignedReferencesZsh2 = verifyNotTree checkUnassignedReferences "#!/bin/zsh\nread -q 'yn?Go? '; echo $yn; read -A arr; echo $arr; integer n=1; echo $n"
prop_checkUnassignedReferencesZsh3 = verifyTree checkUnassignedReferences "#!/bin/bash\necho $reset_color"
prop_checkUnassignedReferencesZsh4 = verifyNotTree checkUnassignedReferences "#!/bin/zsh\nMAP[multi-flag:active]=1; MAP[-r/--reset]=0; (( MAP[first-mark] + MAP[a[b]] ))"
prop_checkUnassignedReferencesZsh5 = verifyTree checkUnassignedReferences "#!/bin/zsh\nfoo=(1 2); (( foo[bar] ))"
prop_checkUnassignedReferencesZshStatHash = verifyNotTree checkUnassignedReferences "#!/bin/zsh\nzmodload zsh/stat\nzstat -H st file\nprint $(( st[mode] & 077 ))"
prop_checkUnassignedReferencesZshStatArray = verifyTree checkUnassignedReferences "#!/bin/zsh\nzmodload zsh/stat\nzstat -A st file\nprint $(( st[mode] & 077 ))"
prop_checkUnassignedReferencesZshParsedOptions = verifyNotTree checkUnassignedReferences "#!/bin/zsh\nzparseopts -D -A opts v n:\nprint $(( opts[count] ))"
prop_checkUnassignedReferencesZshHashDifferentScope = verifyCodesTree checkUnassignedReferences [2154]
    "#!/bin/zsh\nf() { zstat -H st file; }; g() { local -a st=(4); print $(( st[modex] )); }; f; g"
prop_checkUnassignedReferencesZshHashBeforeProducer = verifyCodesTree checkUnassignedReferences [2154]
    "#!/bin/zsh\nst[1]=4\nprint $(( st[modex] )); zstat -H st file"
prop_checkUnassignedReferencesZshHashPositional = verifyCodesTree checkUnassignedReferences [2154]
    "#!/bin/zsh\nst[1]=4\nzstat -- -H st\nprint $(( st[modex] ))"
prop_checkUnassignedReferencesZshHashFlagOperand = verifyCodesTree checkUnassignedReferences [2154]
    "#!/bin/zsh\nst[1]=4\nzstat -F -H st file\nprint $(( st[modex] ))"
prop_checkUnassignedReferencesZshHashExternalStat = verifyCodesTree checkUnassignedReferences [2154]
    "#!/bin/zsh\nzstat -A st file\ncommand stat -H st\nprint $(( st[modex] ))"
prop_checkUnassignedReferencesZshHashShadowed = verifyCodesTree checkUnassignedReferences [2154]
    "#!/bin/zsh\nst[1]=4\nzstat() { :; }; zstat -H st file\nprint $(( st[modex] ))"
prop_checkUnassignedReferencesBashStatHash = verifyCodesTree checkUnassignedReferences [2154]
    "#!/bin/bash\nst[1]=4\nzstat -H st file\nprint $(( st[modex] ))"
prop_checkUnassignedReferencesShStatHash = verifyCodesTree checkUnassignedReferences [2154]
    "#!/bin/sh\nst=4\nzstat -H st file\nprint $(( st[modex] ))"
prop_checkUnassignedReferencesZsh6 = verifyTree checkUnassignedReferences "#!/bin/zsh\nMAP[$bar]=1"
prop_checkUnassignedReferencesZsh7 = verifyTree checkUnassignedReferences "#!/bin/zsh\n(( MAP[x] + bar ))"
prop_checkUnassignedReferencesZsh8 = verifyNotTree checkUnassignedReferences "#!/bin/zsh\nalias urlencode=\"perl -e '\\$new=\\$ARGV[0]; print \\\"\\$new\\\";'\""
prop_checkUnassignedReferencesZsh9 = verifyTree checkUnassignedReferences "#!/bin/zsh\nalias foo='cd \"$bar\"'"
prop_checkUnassignedReferencesZsh10 = verifyNotTree checkUnassignedReferences "# shellcheck shell=zsh\necho $_plugin_dir ${_plugin_map[x]}"
prop_checkUnassignedReferencesZsh11 = verifyTree checkUnassignedReferences "# shellcheck shell=zsh\n_plugin_dir=x; echo $_plugin_dri"
prop_checkUnassignedReferencesZsh12 = verifyTree checkUnassignedReferences "#!/bin/bash\necho $_plugin_dir"
prop_checkUnassignedReferencesZsh13 = verifyNotTree checkUnassignedReferences "# shellcheck shell=zsh\necho ${zplugs[$1]} ${(k)zplugs[@]} $zplugs[a]; (( zplugs[b] ))"
prop_checkUnassignedReferencesZsh14 = verifyTree checkUnassignedReferences "# shellcheck shell=zsh\necho $plugin_dir"
prop_checkUnassignedReferencesZsh15 = verifyNotTree checkUnassignedReferences "#!/bin/zsh\necho $http_proxy $curtag $git_info[prompt]"
prop_checkUnassignedReferencesZsh16 = verifyTree checkUnassignedReferences "#!/bin/bash\necho $http_proxy"
prop_checkUnassignedReferencesZsh30 = verifyNotTree checkUnassignedReferences "#!/bin/zsh\n_fzf_complete_foo() { [[ $prefix = */* ]] && x=$lbuf; echo $x; }"
prop_checkUnassignedReferencesZsh31 = verifyTree checkUnassignedReferences "#!/bin/zsh\nfoo() { [[ $prefix = */* ]]; }"
prop_checkUnassignedReferencesZshComplete1 = verifyTree checkUnassignedReferences "#!/bin/zsh\nprintf '<%s>' \"$release_cache_root\" \"$release_cache_key\" \"$release_cache_mode\""
prop_checkUnassignedReferencesZshComplete2 = verifyTree checkUnassignedReferences "#!/bin/zsh\nprint $_bundle_manifest"
prop_checkUnassignedReferencesZshComplete3 = verifyTree checkUnassignedReferences "#!/bin/zsh\nprint ${settings[profile]}"
prop_checkUnassignedReferencesZshComplete4 = verifyNotTree checkUnassignedReferences "#!/bin/zsh\nsource lib.zsh; print $_bundle_manifest"
prop_checkUnassignedReferencesZshComplete5 = verifyNotTree checkUnassignedReferences "#!/bin/zsh\nfoo::bar; print $_bundle_manifest"
prop_checkUnassignedReferencesZshComplete7 = verifyNotTree checkUnassignedReferences "#!/bin/zsh\nlocal x=$1; print $_bundle_manifest $x"
prop_checkUnassignedReferencesZshComplete8 = verifyNotTree checkUnassignedReferences "#!/bin/zsh\nemulate -L zsh; print $_bundle_manifest"
prop_checkUnassignedReferencesZshComplete6 = verifyTree checkUnassignedReferences "#!/bin/zsh\nfoo::bar() { x; }; foo::bar; print $_bundle_manifest"
prop_checkUnassignedReferencesZsh26 = verifyNotTree checkUnassignedReferences "# shellcheck shell=zsh\necho $test_abbr_long $test_abbr_short $test_abbr_long_2"
prop_checkUnassignedReferencesZshNounset1 = verifyTree checkUnassignedReferences "#!/bin/zsh\nsetopt no_unset; print $client_cache_path $client_cache_key $client_cache_ttl"
prop_checkUnassignedReferencesZshNounset2 = verifyTree checkUnassignedReferences "#!/bin/zsh\nset -u; print $_plugin_dir"
prop_checkUnassignedReferencesZshNounset3 = verifyTree checkUnassignedReferences "#!/bin/zsh\nemulate -L zsh -o nounset; print ${table[$1]}"
prop_checkUnassignedReferencesZshFzfOutside = verifyTree checkUnassignedReferences
    "#!/bin/zsh\n_fzf_complete_foo() { echo $prefix; }; unrelated() { echo $prefix; }"
prop_checkUnassignedReferencesZsh27 = verifyTree checkUnassignedReferences "#!/bin/zsh\necho $test_abbr_long $test_abbr_short"
prop_checkUnassignedReferencesZsh28 = verifyTree checkUnassignedReferences "#!/bin/zsh\ntest_abbr_x=1; echo $test_abbr_long $test_abbr_short $test_abbr_other"
prop_checkUnassignedReferencesZsh29 = verifyTree checkUnassignedReferences "#!/bin/bash\necho $test_abbr_long $test_abbr_short $test_abbr_long_2"
prop_checkUnassignedReferencesZsh22 = verifyTree checkUnassignedReferences "#!/bin/zsh\nPR_RST=x; echo ${PM_RST}"
prop_checkUnassignedReferencesZsh23 = verifyNotTree checkUnassignedReferences "#!/bin/zsh\nfzf_base=${FZF_BASE}"
prop_checkUnassignedReferencesZsh24 = verifyNotTree checkUnassignedReferences "#!/bin/zsh\nZVM_INIT_DONE=1; echo $ZVM_INIT_MODE"
prop_checkUnassignedReferencesZsh25 = verifyNotTree checkUnassignedReferences "#!/bin/zsh\nP9K_PYENV_SOURCES=1; P9K_PYENV_SHOW=1; echo $P9K_PLENV_SOURCES $P9K_PLENV_SHOW"
prop_checkUnassignedReferencesZsh17 = verifyTree checkUnassignedReferences "#!/bin/zsh\necho $fg_blod[black]"
prop_checkUnassignedReferencesZsh18 = verifyTree checkUnassignedReferences "#!/bin/zsh\nparts=(a b); echo $part[5]"
prop_checkUnassignedReferencesZsh19 = verifyTree checkUnassignedReferences "#!/bin/zsh\necho ${flags[@]}"
prop_checkUnassignedReferencesZsh20 = verifyTree checkUnassignedReferences "#!/bin/zsh\necho ${zplugs[$1]} $zplugs"
prop_checkUnassignedReferencesZsh21 = verifyTree checkUnassignedReferences "#!/bin/bash\necho ${zplugs[$1]}"
prop_checkUnassignedReferences7 = verifyNotTree checkUnassignedReferences "getopts ':h' foo; echo $foo"
prop_checkUnassignedReferences8 = verifyNotTree checkUnassignedReferences "let 'foo = 1'; echo $foo"
prop_checkUnassignedReferences9 = verifyNotTree checkUnassignedReferences "echo ${foo-bar}"
prop_checkUnassignedReferences10 = verifyNotTree checkUnassignedReferences "echo ${foo:?}"
prop_checkUnassignedReferences11 = verifyNotTree checkUnassignedReferences "declare -A foo; echo \"${foo[@]}\""
prop_checkUnassignedReferences12 = verifyNotTree checkUnassignedReferences "typeset -a foo; echo \"${foo[@]}\""
prop_checkUnassignedReferences13 = verifyNotTree checkUnassignedReferences "f() { local foo; echo $foo; }"
prop_checkUnassignedReferences14 = verifyNotTree checkUnassignedReferences "foo=; echo $foo"
prop_checkUnassignedReferences15 = verifyNotTree checkUnassignedReferences "f() { true; }; export -f f"
prop_checkUnassignedReferences16 = verifyNotTree checkUnassignedReferences "declare -A foo=( [a b]=bar ); echo ${foo[a b]}"
prop_checkUnassignedReferences17 = verifyNotTree checkUnassignedReferences "USERS=foo; echo $USER"
prop_checkUnassignedReferences18 = verifyNotTree checkUnassignedReferences "FOOBAR=42; export FOOBAR="
prop_checkUnassignedReferences19 = verifyNotTree checkUnassignedReferences "readonly foo=bar; echo $foo"
prop_checkUnassignedReferences20 = verifyNotTree checkUnassignedReferences "printf -v foo bar; echo $foo"
prop_checkUnassignedReferences21 = verifyTree checkUnassignedReferences "echo ${#foo}"
prop_checkUnassignedReferences22 = verifyNotTree checkUnassignedReferences "echo ${!os*}"
prop_checkUnassignedReferences23 = verifyTree checkUnassignedReferences "declare -a foo; foo[bar]=42;"
prop_checkUnassignedReferences24 = verifyNotTree checkUnassignedReferences "declare -A foo; foo[bar]=42;"
prop_checkUnassignedReferences25 = verifyNotTree checkUnassignedReferences "declare -A foo=(); foo[bar]=42;"
prop_checkUnassignedReferences26 = verifyNotTree checkUnassignedReferences "a::b() { foo; }; readonly -f a::b"
prop_checkUnassignedReferences27 = verifyNotTree checkUnassignedReferences ": ${foo:=bar}"
prop_checkUnassignedReferences28 = verifyNotTree checkUnassignedReferences "#!/bin/ksh\necho \"${.sh.version}\"\n"
prop_checkUnassignedReferences29 = verifyNotTree checkUnassignedReferences "if [[ -v foo ]]; then echo $foo; fi"
prop_checkUnassignedReferences30 = verifyNotTree checkUnassignedReferences "if [[ -v foo[3] ]]; then echo ${foo[3]}; fi"
prop_checkUnassignedReferences31 = verifyNotTree checkUnassignedReferences "X=1; if [[ -v foo[$X+42] ]]; then echo ${foo[$X+42]}; fi"
prop_checkUnassignedReferences32 = verifyNotTree checkUnassignedReferences "if [[ -v \"foo[1]\" ]]; then echo ${foo[@]}; fi"
prop_checkUnassignedReferences33 = verifyNotTree checkUnassignedReferences "f() { local -A foo; echo \"${foo[@]}\"; }"
prop_checkUnassignedReferences34 = verifyNotTree checkUnassignedReferences "declare -A foo; (( foo[bar] ))"
prop_checkUnassignedReferences35 = verifyNotTree checkUnassignedReferences "echo ${arr[foo-bar]:?fail}"
prop_checkUnassignedReferences36 = verifyNotTree checkUnassignedReferences "read -a foo -r <<<\"foo bar\"; echo \"$foo\""
prop_checkUnassignedReferences37 = verifyNotTree checkUnassignedReferences "var=howdy; printf -v 'array[0]' %s \"$var\"; printf %s \"${array[0]}\";"
prop_checkUnassignedReferences38 = verifyTree (checkUnassignedReferences' True) "echo $VAR"
prop_checkUnassignedReferences39 = verifyNotTree checkUnassignedReferences "builtin export var=4; echo $var"
prop_checkUnassignedReferences40 = verifyNotTree checkUnassignedReferences ": ${foo=bar}"
prop_checkUnassignedReferences41 = verifyNotTree checkUnassignedReferences "mapfile -t files 123; echo \"${files[@]}\""
prop_checkUnassignedReferences42 = verifyNotTree checkUnassignedReferences "mapfile files -t; echo \"${files[@]}\""
prop_checkUnassignedReferences43 = verifyNotTree checkUnassignedReferences "mapfile --future files; echo \"${files[@]}\""
prop_checkUnassignedReferences_minusNPlain   = verifyNotTree checkUnassignedReferences "if [ -n \"$x\" ]; then echo $x; fi"
prop_checkUnassignedReferences_minusZPlain   = verifyNotTree checkUnassignedReferences "if [ -z \"$x\" ]; then echo \"\"; fi"
prop_checkUnassignedReferences_minusNBraced  = verifyNotTree checkUnassignedReferences "if [ -n \"${x}\" ]; then echo $x; fi"
prop_checkUnassignedReferences_minusZBraced  = verifyNotTree checkUnassignedReferences "if [ -z \"${x}\" ]; then echo \"\"; fi"
prop_checkUnassignedReferences_minusNDefault = verifyNotTree checkUnassignedReferences "if [ -n \"${x:-}\" ]; then echo $x; fi"
prop_checkUnassignedReferences_minusZDefault = verifyNotTree checkUnassignedReferences "if [ -z \"${x:-}\" ]; then echo \"\"; fi"
prop_checkUnassignedReferences50 = verifyNotTree checkUnassignedReferences "echo ${foo:+bar}"
prop_checkUnassignedReferences51 = verifyNotTree checkUnassignedReferences "echo ${foo:+$foo}"
prop_checkUnassignedReferences52 = verifyNotTree checkUnassignedReferences "wait -p pid; echo $pid"
prop_checkUnassignedReferences53 = verifyTree checkUnassignedReferences "x=($foo)"
prop_checkUnassignedReferences54 = verifyNotTree checkUnassignedReferences "f() { run true; echo \"$status $output ${lines[0]}\"; }"
prop_checkUnassignedReferences55 = verifyNotTree checkUnassignedReferences "#!/usr/bin/env bats\n@test 'foo' { run_wrapper; echo \"$status $stderr\"; }"
prop_checkUnassignedReferences56 = verifyTree checkUnassignedReferences "f() { run true; echo $stderr; }"
prop_checkUnassignedReferences57 = verifyNotTree checkUnassignedReferences "f() { run -1 --separate-stderr false; echo \"$stderr ${stderr_lines[0]}\"; }"
prop_checkUnassignedReferences58 = verifyTree checkUnassignedReferences "echo $stderr"
prop_checkUnassignedReferences59 = verifyNotTree checkUnassignedReferences "compgen -V files -G '*'; echo \"${files[@]}\""
prop_checkUnassignedReferences60 = verifyNotTree checkUnassignedReferences "compgen -A function -V funcs; echo \"${funcs[@]}\""

prop_checkUnassignedReferencesZshEval1 = verifyNotTree checkUnassignedReferences "#!/bin/zsh\neval \"tab_title=$1\"; print $tab_title"
prop_checkUnassignedReferencesZshEval2 = verifyNotTree checkUnassignedReferences "#!/bin/zsh\neval \"local foo=\\\"$1\\\"\"; print $foo"
prop_checkUnassignedReferencesZshEval3 = verifyTree checkUnassignedReferences "#!/bin/zsh\neval \"other=$1\"; print $foo"
prop_checkUnassignedReferencesZshEvalOperand = verifyCodesTree checkUnassignedReferences [2154]
    "#!/bin/zsh\neval 'printf \"%s\\n\" endpoint=demo'; print \"$endpoint\""
prop_checkUnassignedReferencesZshEvalQuotedCode = verifyCodesTree checkUnassignedReferences [2154]
    "#!/bin/zsh\neval 'print \" endpoint=demo \"'; print \"$endpoint\""
prop_checkUnassignedReferencesZshEval4 = verifyTree checkUnassignedReferences "#!/bin/bash\neval \"tab_title=$1\"; echo $tab_title"
prop_checkUnassignedReferencesZshStyle1 = verifyNotTree checkUnassignedReferences "#!/bin/zsh\n-ftb-zstyle -s trigger trigger_key || return; print $trigger_key"
prop_checkUnassignedReferencesZshStyleLiteral = verifyCodesTree checkUnassignedReferences [2154]
    "#!/bin/zsh\n-ftb-zstyle -s trigger value; print \"$trigger\""
prop_checkUnassignedReferencesZshStyle2 = verifyTree checkUnassignedReferences "#!/bin/zsh\n-ftb-style -s trigger trigger_key || return; print $trigger_key"
prop_checkUnassignedReferencesZshPrefix1 = verifyNotTree checkUnassignedReferences "#!/bin/zsh\nlist=(a b) _describe x list"
prop_checkUnassignedReferencesZshPrefix2 = verifyTree checkUnassignedReferences "#!/bin/zsh\nlist=(a b) print $list"
prop_checkUnassignedReferencesZshPrompt1 = verifyNotTree checkUnassignedReferences "#!/bin/zsh\nPROMPT='${seg_'$1'}'"
prop_checkUnassignedReferencesZshPrompt2 = verifyNotTree checkUnassignedReferences "#!/bin/zsh\nPROMPT='${chroot_name:+($chroot_name)}'"
prop_checkUnassignedReferencesZshPrompt3 = verifyTree checkUnassignedReferences "#!/bin/zsh\nPROMPT='${chroot_name}'"
checkUnassignedReferences = checkUnassignedReferences' False
checkUnassignedReferences' includeGlobals params t = warnings
  where
    (readMap, writeMap) = execState (mapM tally $ variableFlow params) (Map.empty, Map.empty)
    defaultAssigned = Map.fromList $ map (\a -> (a, ())) $ filter (not . null) $ shellInternalVariables params

    tally (Assignment (_, _, name, _))  =
        modify (\(read, written) -> (read, Map.insert name () written))
    -- zsh completion specs: see zshSpecStringNames
    tally (Reference (_, T_SingleQuoted {}, _)) | shellType params == Zsh = return ()
    tally (Reference (base, place, name))
        | shellType params == Zsh && (isUnknownKey place || isQuotedInAlias base place name || isFzfParameter place name
            || isSetForCommand base name || isPartOfPrompt place name) = return ()
    tally (Reference (_, place, name)) =
        modify (\(read, written) -> (Map.insertWith (const id) name place read, written))
    tally _ = return ()

    unassigned = Map.toList $ Map.difference (Map.difference (Map.difference readMap writeMap) defaultAssigned) zshAssigned
    -- zsh: names that are set by eval "name=$value", and by wrappers of zstyle
    -- like `-ftb-zstyle -s trigger name`
    zshAssigned
        | shellType params == Zsh = Map.fromList . map (\x -> (x, ())) . execWriter $ doAnalysis (tell . setIn) t
        | otherwise = Map.empty
    setIn x =
        case x of
            T_SimpleCommand _ _ (_:args) -> case fromMaybe "" $ getCommandName x of
                "eval" -> namesSetBy $ unwords $ map (getLiteralStringDef "\0") args
                "-ftb-zstyle" -> case map getLiteralString args of
                    [Just flag, _, Just name] | flag `elem` ["-s", "-a"], isVariableName name -> [name]
                    _ -> []
                _ -> []
            _ -> []
    namesSetBy text = fromMaybe [] $ do
        script <- parseZshFragment text
        return [name
               | statements <- getCommandSequences script
               , T_Pipeline _ [] [T_Redirecting _ [] cmd@(T_SimpleCommand _ _ argv)] <- statements
               , null argv || getCommandName cmd `elem` map Just ["local", "typeset", "integer", "float", "export", "readonly"]
               , (_, _, name, source) <- getZshModifiedVariables cmd
               , isVariableName name, isTrueAssignmentSource source ]
    writtenVars = [(x, length x) | x <- Map.keys writeMap, isVariableName x]
    -- In zsh, a misspelled name can also be meant for one of zsh's own
    zshNames =
        if shellType params == Zsh
        then [(x, length x) | x <- zshInternalVariables ++ zshBundledFunctionVariables, any isLower x]
        else []

    getBestMatch var = do
        (match, score) <- listToMaybe best
        guard $ goodMatch var match score
        return match
      where
        -- goodMatch accepts at most two edits, and the edit distance is at least the
        -- difference in length, so longer or shorter names can never be the answer.
        -- Skipping them saves most of the work in files with many variables.
        len = length var
        matches = [(x, match var x) | (x, lx) <- writtenVars ++ zshNames, abs (lx - len) <= 2]
        best = sortBy (comparing snd) matches
        goodMatch var match score =
            let l = length match in
                l > 3 && score <= 1
                || l > 7 && score <= 2

    isLocal = any isLower

    -- vcs_info sets vcs_info_msg_0_, vcs_info_msg_1_ and so on
    isZshVcsInfo var = shellType params == Zsh && var `matches` vcsInfoRegex
    vcsInfoRegex = mkRegex "^vcs_info_msg_[0-9]+_$"

    -- zsh: the bar in (( foo[bar] )) is a string if foo is an associative
    -- array, and that may be declared in another file
    isUnknownKey place =
        case place of
            TA_Variable {} -> isKey . NE.toList $ getPath (parentMap params) place
            _ -> False
    isKey path =
        case path of
            child : parent@(TA_Variable _ name indices) : rest
                | any (isSame child) indices -> not (isZshIndexedNameAt params parent name) || isKey (parent : rest)
            child : parent@(T_Assignment _ _ name indices _) : _
                | any (isSame child) indices -> not $ isZshIndexedNameAt params parent name
            _ : parent : rest | isArithmetic parent -> isKey (parent : rest)
            _ -> False
    isSame a b = getId a == getId b
    isArithmetic t =
        case t of
            TA_Variable {} -> True
            TA_Assignment {} -> True
            TA_Binary {} -> True
            TA_Unary {} -> True
            TA_Trinary {} -> True
            TA_Sequence {} -> True
            TA_Parenthesis {} -> True
            TA_Expansion {} -> True
            _ -> False

    -- zsh: the $x in alias foo='perl -e '\''$x = 1'\' is never expanded
    isQuotedInAlias base place name =
        case base of
            T_SimpleCommand {} | getCommandName base == Just "alias" ->
                name `notElem` getVariablesFromLiteral (dropSingleQuoted False $ getLiteralStringDef " " place)
            _ -> False
    dropSingleQuoted inDouble s =
        case s of
            '\\' : c : rest -> '\\' : c : dropSingleQuoted inDouble rest
            '"' : rest -> '"' : dropSingleQuoted (not inDouble) rest
            '\'' : rest | not inDouble -> dropSingleQuoted False . drop 1 $ dropWhile (/= '\'') rest
            c : rest -> c : dropSingleQuoted inDouble rest
            [] -> []

    -- zsh: a name that starts with _ is private to a plugin by convention, and
    -- one that's only used with keys, as in ${table[$key]}, is an associative
    -- array. Plugins often set these in another file than they use them in.
    -- A name that's almost the same as one that's set here is still reported,
    -- and so is everything where an unset parameter is an error.
    isZshForeign var =
        shellType params == Zsh && not (unsetsZshUnset params) && not isComplete && isNothing (getBestMatch var)
            && ("_" `isPrefixOf` var || all isKeyLookup (Map.findWithDefault [] var placeMap) || isInFamily var)
    -- A script that's run on its own, and that doesn't load or call anything
    -- from elsewhere. Names like _foo, .foo, +foo and foo::bar are functions.
    -- The body of an autoloaded function can have a shebang, too, but also
    -- local variables and options, or declares global variables.
    isComplete = hasShebang t
        && not (any (\x -> zshNeedsOthers params x || zshIsBodySign params x || isGlobalDeclaration x) . execWriter $ doAnalysis (tell . (:[])) t)
    isGlobalDeclaration x =
        case x of
            T_SimpleCommand {} -> not (isInZshFunction params x) && getCommandName x `elem` map Just ["typeset", "declare"]
                && "g" `elem` map snd (getAllFlags x)
            _ -> False
    -- Three names like test_foo_x, test_foo_y and test_foo_z, and none is set:
    -- these come from one place
    isInFamily var =
        case familyOf var of
            Just family -> length (filter (\name -> familyOf name == Just family) unassignedNames) >= 3
                && null [name | name <- Map.keys writeMap, familyOf name == Just family]
            Nothing -> False
    familyOf name =
        case splitOn '_' name of
            a : b : _ : _ | length (a ++ b) >= 6 -> Just (a, b)
            _ -> Nothing
    unassignedNames = filter isVariableName $ map fst unassigned
    placeMap = Map.fromListWith (++) [(name, [place]) | Reference (_, place, name) <- variableFlow params]
    isKeyLookup place =
        case place of
            TA_Variable _ _ (_:_) -> True
            T_DollarBraced _ _ l ->
                let str = concat $ oversimplify l
                    (letters, rest) = zshFlagsAndRest str
                    subscript = drop 1 $ dropWhile isVariableChar rest
                in take 1 (dropWhile isVariableChar rest) == "["
                    && (any (`elem` "kv") letters || not (any (`isPrefixOf` subscript) ["@]", "*]"]))
            _ -> False
    zshFlagsAndRest str =
        case str of
            '(':rest -> zshFlags rest
            _ -> ("", dropWhile (`elem` "#+^=~") str)

    -- zsh: list=(a b) _describe x list
    isSetForCommand base name =
        case base of
            T_SimpleCommand _ assignments (_:_) -> name `elem` [x | T_Assignment _ _ x _ _ <- assignments]
            _ -> False
    -- zsh: in PROMPT='${x_'$n'}', x_ is only the start of a name, and in
    -- PROMPT='${x:+[$x]}' it's fine if x isn't set
    isPartOfPrompt place name =
        case place of
            T_Assignment _ _ _ _ word ->
                let text = getLiteralStringDef "\1" word
                    after = [drop (length name) rest | Just rest <- concatMap reads' (tails text)]
                    reads' s = [stripPrefix "${" s >>= startsWithName, stripPrefix "$" s >>= startsWithName]
                    startsWithName s = if name `isPrefixOf` s && not (any isVariableChar . take 1 $ drop (length name) s) then Just s else Nothing
                in not (null after) && all ((== "\1") . take 1) after
                    || any (\s -> any (`isPrefixOf` s) [":+", "+", ":-", "-"]) after
            _ -> False

    -- fzf sets these in a completion invocation. Scope the exception to
    -- references in the callback so unrelated functions can still warn.
    isFzfParameter place name = name `elem` ["prefix", "lbuf", "tokens"]
        && case find isFunction (NE.toList $ getPath (parentMap params) place) of
            Just (T_Function _ _ _ fn _) -> "_fzf_complete_" `isPrefixOf` fn
            _ -> False

    warningForGlobals var place = do
        match <- getBestMatch var
        guard $ shellType params /= Zsh || isZshMisspelling var match
        return $ info (getId place) 2153 $
            "Possible misspelling: " ++ var ++ " may not be assigned. Did you mean " ++ match ++ "?"

    -- zsh: FOO and foo are a setting and its value, and FOO_A_SIZE is of the
    -- same kind as FOO_B_SIZE. A misspelling differs by one letter in a word
    -- that's in no other name.
    isZshMisspelling var match =
        (dist var match == 1 || isSwapped var match)
            && map toLower var /= map toLower match
            && dropWhile (== '_') var /= dropWhile (== '_') match
            && null [name | name <- Map.keys readMap, name /= var, word <- splitOn '_' var, word `notElem` splitOn '_' match, word `elem` splitOn '_' name]
    splitOn c s = case break (== c) s of
        (word, _:rest) -> word : splitOn c rest
        (word, []) -> [word]

    warningForLocals var place =
        return $ warn (getId place) 2154 $
            var ++ " is referenced but not assigned" ++ optionalTip ++ "."
      where
        optionalTip =
            if var `elem` commonCommands
            then " (for output from commands, use \"$(" ++ var ++ " ..." ++ ")\" )"
            else fromMaybe "" $ do
                    match <- getBestMatch var
                    return $ " (did you mean '" ++ match ++ "'?)"

    warningFor (var, place) = do
        guard $ isVariableName var
        guard . not $ isException var place || isGuarded place || isZshVcsInfo var || isZshForeign var
        (if includeGlobals || isLocal var
         then warningForLocals
         else warningForGlobals) var place

    warnings = execWriter . sequence $ mapMaybe warningFor unassigned

    -- ${foo[bar baz]} may not be referencing bar/baz. Just skip these.
    -- We can also have ${foo:+$foo} should be treated like [[ -n $foo ]] && echo $foo
    isException var t = any shouldExclude $ getPath (parentMap params) t
      where
        shouldExclude t =
            case t of
                (T_DollarBraced _ _ l) ->
                    let str = concat $ oversimplify l
                        ref = getBracedReference str
                        mod = getBracedModifier str
                    in
                        -- Either we're used as an array index like ${arr[here]}
                        ref /= var ||
                        -- or the reference is guarded by a parent, ${here:+foo$here}
                        "+" `isPrefixOf` mod || ":+" `isPrefixOf` mod
                _ -> False

    isGuarded (T_DollarBraced _ _ v) =
        rest `matches` guardRegex
      where
        name = concat $ oversimplify v
        rest = dropWhile isVariableChar $ dropWhile (`elem` "#!") name
    isGuarded _ = False
    --  :? or :- with optional array index and colon
    guardRegex = mkRegex "^(\\[.*\\])?:?[-?]"

    match var candidate
        | var /= candidate && map toLower var == map toLower candidate = 1
        -- fg_blod for fg_bold
        | shellType params == Zsh && isSwapped var candidate = 1
        | otherwise = dist var candidate
    isSwapped (a:b:as) (c:d:cs) | a /= c = a == d && b == c && as == cs
    isSwapped (a:as) (c:cs) | a == c = isSwapped as cs
    isSwapped _ _ = False


prop_checkGlobsAsOptions1 = verify checkGlobsAsOptions "rm *.txt"
prop_checkGlobsAsOptionsZsh1 = verifyNot checkGlobsAsOptions "#!/bin/zsh\nnoglob rm *"
prop_checkGlobsAsOptionsZsh2 = verify checkGlobsAsOptions "#!/bin/zsh\nrm *"
prop_checkGlobsAsOptionsZsh3 = verify checkGlobsAsOptions "#!/bin/zsh -f\nrm *"
prop_checkGlobsAsOptionsZsh4 = verifyNot checkGlobsAsOptions "#!/bin/zsh\nunsetopt GLOB\nrm *"
prop_checkGlobsAsOptionsZsh5 = verifyNot checkGlobsAsOptions "#!/bin/zsh\nexec noglob rm *"
prop_checkGlobsAsOptionsZsh6 = verifyNot checkGlobsAsOptions "#!/bin/zsh\nbuiltin noglob rm *; nocorrect noglob rm *; noglob - rm *"
prop_checkGlobsAsOptionsZsh7 = verify checkGlobsAsOptions "#!/bin/zsh\nnoglob echo $(rm *)"
prop_checkGlobsAsOptionsZsh8 = verify checkGlobsAsOptions "#!/bin/zsh\nexec rm *"
prop_checkGlobsAsOptions2 = verify checkGlobsAsOptions "ls ??.*"
prop_checkGlobsAsOptions3 = verifyNot checkGlobsAsOptions "rm -- *.txt"
prop_checkGlobsAsOptions4 = verifyNot checkGlobsAsOptions "*.txt"
prop_checkGlobsAsOptions5 = verifyNot checkGlobsAsOptions "echo 'Files:' *.txt"
prop_checkGlobsAsOptions6 = verifyNot checkGlobsAsOptions "printf '%s\\n' *"
prop_checkGlobsAsOptions7 = verifyNot checkGlobsAsOptions "set -f; ls *"
prop_checkGlobsAsOptions8 = verifyNot checkGlobsAsOptions "set -o noglob\nrm *"
checkGlobsAsOptions params cmd@(T_SimpleCommand _ _ args) =
    unless (((fromMaybe "" $ getCommandBasename cmd) `elem` ["echo", "printf"]) || hasNoglob params || isZshNoglobbed params cmd) $
        mapM_ check $ takeWhile (not . isEndOfArgs) (drop 1 args)
  where
    check v@(T_NormalWord _ (T_Glob id s:_)) | s == "*" || s == "?" =
        info id 2035 "Use ./*glob* or -- *glob* so names with dashes won't become options."
    check _ = return ()

    isEndOfArgs t =
        case concat $ oversimplify t of
            "--" -> True
            ":::" -> True
            "::::" -> True
            _ -> False

checkGlobsAsOptions _ _ = return ()


prop_checkWhileReadPitfalls1 = verify checkWhileReadPitfalls "while read foo; do ssh $foo uptime; done < file"
prop_checkWhileReadPitfalls2 = verifyNot checkWhileReadPitfalls "while read -u 3 foo; do ssh $foo uptime; done 3< file"
prop_checkWhileReadPitfalls3 = verifyNot checkWhileReadPitfalls "while true; do ssh host uptime; done"
prop_checkWhileReadPitfalls4 = verifyNot checkWhileReadPitfalls "while read foo; do ssh $foo hostname < /dev/null; done"
prop_checkWhileReadPitfalls5 = verifyNot checkWhileReadPitfalls "while read foo; do echo ls | ssh $foo; done"
prop_checkWhileReadPitfalls6 = verifyNot checkWhileReadPitfalls "while read foo <&3; do ssh $foo; done 3< foo"
prop_checkWhileReadPitfalls7 = verify checkWhileReadPitfalls "while read foo; do if true; then ssh $foo uptime; fi; done < file"
prop_checkWhileReadPitfalls8 = verifyNot checkWhileReadPitfalls "while read foo; do ssh -n $foo uptime; done < file"
prop_checkWhileReadPitfalls9 = verify checkWhileReadPitfalls "while read foo; do ffmpeg -i foo.mkv bar.mkv -an; done"
prop_checkWhileReadPitfalls10 = verify checkWhileReadPitfalls "while read foo; do mplayer foo.ogv > file; done"
prop_checkWhileReadPitfalls11 = verifyNot checkWhileReadPitfalls "while read foo; do mplayer foo.ogv <<< q; done"
prop_checkWhileReadPitfalls12 = verifyNot checkWhileReadPitfalls "while read foo\ndo\nmplayer foo.ogv << EOF\nq\nEOF\ndone"
prop_checkWhileReadPitfalls13 = verify checkWhileReadPitfalls "while read foo; do x=$(ssh host cmd); done"
prop_checkWhileReadPitfalls14 = verify checkWhileReadPitfalls "while read foo; do echo $(ssh host cmd) < /dev/null; done"
prop_checkWhileReadPitfalls15 = verify checkWhileReadPitfalls "while read foo; do ssh $foo cmd & done"

checkWhileReadPitfalls params (T_WhileExpression id [command] contents)
        | isStdinReadCommand command =
    mapM_ checkMuncher contents
  where
    -- Map of munching commands to a function that checks if the flags should exclude it
    munchers = Map.fromList [
        ("ssh", (hasFlag, addFlag, "-n")),
        ("ffmpeg", (hasArgument, addFlag, "-nostdin")),
        ("mplayer", (hasArgument, addFlag, "-noconsolecontrols")),
        ("HandBrakeCLI", (\_ _ -> False, addRedirect, "< /dev/null"))
        ]
    -- Use flag parsing, e.g. "-an" -> "a", "n"
    hasFlag ('-':flag) = elem flag . map snd . getAllFlags
    -- Simple string match, e.g. "-an" -> "-an"
    hasArgument arg = elem arg . mapMaybe getLiteralString . fromJust . getCommandArgv
    addFlag string cmd = fixWith [replaceEnd (getId $ getCommandTokenOrThis cmd) params 0 (' ':string)]
    addRedirect string cmd = fixWith [replaceEnd (getId cmd) params 0 (' ':string)]

    isStdinReadCommand (T_Pipeline _ _ [T_Redirecting id redirs cmd]) =
        let plaintext = oversimplify cmd
        in headOrDefault "" plaintext == "read"
            && ("-u" `notElem` plaintext)
            && not (any stdinRedirect redirs)
    isStdinReadCommand _ = False

    checkMuncher :: Token -> Writer [TokenComment] ()
    checkMuncher (T_Pipeline _ _ (T_Redirecting _ redirs cmd:_)) = do
        -- Check command substitutions regardless of the command
        case cmd of
            T_SimpleCommand _ vars args ->
                mapM_ checkMuncher $ concat $ concatMap getCommandSequences $ concatMap getWords $ vars ++ args
            _ -> return ()

        unless (any stdinRedirect redirs) $ do
            -- Recurse into ifs/loops/groups/etc if this doesn't redirect
            mapM_ checkMuncher $ concat $ getCommandSequences cmd

            -- Check the actual command
            sequence_ $ do
                name <- getCommandBasename cmd
                (check, fix, flag) <- Map.lookup name munchers
                guard $ not (check flag cmd)

                return $ do
                    info id 2095 $
                        name ++ " may swallow stdin, preventing this loop from working properly."
                    warnWithFix (getId cmd) 2095
                        ("Use " ++ name ++ " " ++ flag ++ " to prevent " ++ name ++ " from swallowing stdin.")
                        (fix flag cmd)
    checkMuncher (T_Backgrounded _ t) = checkMuncher t
    checkMuncher _ = return ()

    stdinRedirect (T_FdRedirect _ fd op)
        | fd == "0" = True
        | fd == "" =
            case op of
                T_IoFile _ (T_Less _) _ -> True
                T_IoDuplicate _ (T_LESSAND _) _ -> True
                T_HereString _ _ -> True
                T_HereDoc {} -> True
                _ -> False
    stdinRedirect _ = False

    getWords t =
        case t of
            T_Assignment _ _ _ _ x -> getWordParts x
            _ -> getWordParts t
checkWhileReadPitfalls _ _ = return ()


prop_checkPrefixAssign1 = verify checkPrefixAssignmentReference "var=foo echo $var"
prop_checkPrefixAssign2 = verifyNot checkPrefixAssignmentReference "var=$(echo $var) cmd"
prop_checkPrefixAssignZsh1 = verifyNot checkPrefixAssignmentReference "#!/bin/zsh\nZSH=\"$ZSH\" cmd \"$ZSH/foo\""
prop_checkPrefixAssignZsh3 = verifyNot checkPrefixAssignmentReference "#!/bin/zsh\nx=${x/a/b} y=${y#$x} cmd"
prop_checkPrefixAssignZsh4 = verify checkPrefixAssignmentReference "#!/bin/zsh\ny=$x x=1 cmd"
prop_checkPrefixAssignZsh5 = verify checkPrefixAssignmentReference "#!/bin/bash\nx=1 y=$x cmd"
prop_checkPrefixAssignZsh2 = verify checkPrefixAssignmentReference "#!/bin/zsh\nZSH=foo cmd \"$ZSH/foo\""
checkPrefixAssignmentReference params t@(T_DollarBraced id _ value) =
    check path
  where
    name = getBracedReference $ concat $ oversimplify value
    path = NE.toList $ getPath (parentMap params) t
    idPath = map getId path

    check [] = return ()
    check (t:rest) =
        case t of
            T_SimpleCommand _ vars (_:_) -> mapM_ checkVar vars
            _ -> check rest
    checkVar (T_Assignment aId mode aName [] value) |
            aName == name && (aId `notElem` idPath) && not (shellType params == Zsh && (isSame value || isEarlier aId)) = do
        warn aId 2097 "This assignment is only seen by the forked process."
        warn id 2098 "This expansion will not see the mentioned assignment."
    checkVar _ = return ()
    -- zsh: assignments are made in order, so y=$x sees x=1 in x=1 y=$x cmd
    isEarlier aId = or
        [ getId v `elem` idPath
        | T_SimpleCommand _ vars (_:_) <- path, v <- drop 1 $ dropWhile ((/= aId) . getId) vars]
    -- foo="$foo" cmd "$foo"
    isSame value =
        case getWordParts value of
            [T_DollarBraced _ _ l] -> concat (oversimplify l) == name
            _ -> False

checkPrefixAssignmentReference _ _ = return ()

prop_checkCharRangeGlob1 = verify checkCharRangeGlob "ls *[:digit:].jpg"
prop_checkCharRangeGlob2 = verifyNot checkCharRangeGlob "ls *[[:digit:]].jpg"
prop_checkCharRangeGlob3 = verify checkCharRangeGlob "ls [10-15]"
prop_checkCharRangeGlob4 = verifyNot checkCharRangeGlob "ls [a-zA-Z]"
prop_checkCharRangeGlob5 = verifyNot checkCharRangeGlob "tr -d [aa]" -- tr has 2060
prop_checkCharRangeGlob6 = verifyNot checkCharRangeGlob "[[ $x == [!!]* ]]"
prop_checkCharRangeGlob7 = verifyNot checkCharRangeGlob "[[ -v arr[keykey] ]]"
prop_checkCharRangeGlob8 = verifyNot checkCharRangeGlob "[[ arr[keykey] -gt 1 ]]"
prop_checkCharRangeGlob9 = verifyNot checkCharRangeGlob "read arr[keykey]" -- tr has 2313
prop_checkCharRangeGlobZsh1 = verifyNot checkCharRangeGlob "#!/bin/zsh\nnoglob foo -d[noglobal]"
prop_checkCharRangeGlobZsh2 = verify checkCharRangeGlob "#!/bin/zsh\nfoo -d[noglobal]"
prop_checkCharRangeGlobZsh3 = verifyNot checkCharRangeGlob "#!/bin/zsh\nNAME=[async/eval] foo"
prop_checkCharRangeGlobZsh4 = verify checkCharRangeGlob "#!/bin/zsh\nfoo name=[async/eval]"
prop_checkCharRangeGlobZsh5 = verifyNot checkCharRangeGlob "#!/bin/zsh\n[[ $url = ([${litc}[:alnum:]]#)([^${litc}[:alnum:]])* ]]"
prop_checkCharRangeGlobZsh6 = verify checkCharRangeGlob "#!/bin/zsh\n[[ $x == [:space:]#foo ]]"
prop_checkCharRangeGlobZsh7 = verify checkCharRangeGlob "#!/bin/zsh\n[[ $x == [$y][:space:] ]]"
prop_checkCharRangeGlobZshAssignEnabled = verify checkCharRangeGlob
    "#!/bin/zsh\nsetopt GLOB_ASSIGN\nNAME=[aab] foo"
checkCharRangeGlob p t@(T_Glob id str) |
  isCharClass str && not isIgnoredCommand && not (isDereferenced t) && not (isZshNoglobbed p t) && not isZshValue && not isInZshBrackets =
    if ":" `isPrefixOf` contents
        && ":" `isSuffixOf` contents
        && contents /= ":"
    then warn id 2101 "Named class needs outer [], e.g. [[:digit:]]."
    else
        when ('[' `notElem` contents && hasDupes) $
            info id 2102 "Ranges can only match single chars (mentioned due to duplicates)."
  where
    -- zsh: [${x}[:alnum:]] is read in three pieces
    isInZshBrackets = shellType p == Zsh &&
        case NE.toList $ getPath (parentMap p) t of
            _ : T_NormalWord _ parts : _ -> openBrackets (takeWhile ((/= id) . getId) parts) > (0 :: Int)
            _ -> False
    openBrackets = foldl' count 0 . concatMap textOf
    textOf x = case x of
        T_Literal _ s -> s
        T_Glob _ s -> s
        _ -> ""
    count n c = case c of
        '[' -> n + 1
        ']' -> max 0 (n - 1)
        _ -> n
    -- zsh: the value of x=[foo] isn't expanded
    isZshValue = shellType p == Zsh && not (setsZshGlobAssign p) &&
        case NE.toList $ getPath (parentMap p) t of
            _ : T_NormalWord {} : T_Assignment {} : _ -> True
            _ -> False
    isCharClass str = "[" `isPrefixOf` str && "]" `isSuffixOf` str
    contents = dropNegation . drop 1 . take (length str - 1) $ str
    hasDupes = any ((>1) . length) . group . sort . filter (/= '-') $ contents
    dropNegation s =
        case s of
            '!':rest -> rest
            '^':rest -> rest
            x -> x

    isIgnoredCommand = fromMaybe False $ do
        cmd <- getClosestCommand (parentMap p) t
        return $ isCommandMatch cmd (`elem` ["tr", "read"])

    -- Check if this is a dereferencing context like [[ -v array[operandhere] ]]
    isDereferenced = fromMaybe False . msum . NE.map isDereferencingOp . getPath (parentMap p)
    isDereferencingOp t =
        case t of
            TC_Binary _ DoubleBracket str _ _ -> return $ isDereferencingBinaryOp str
            TC_Unary _ _ str _ -> return $ str == "-v"
            T_SimpleCommand {} -> return False
            _ -> Nothing
checkCharRangeGlob _ _ = return ()



prop_checkCdAndBack1 = verify checkCdAndBack "for f in *; do cd $f; git pull; cd ..; done"
prop_checkCdAndBack2 = verifyNot checkCdAndBack "for f in *; do cd $f || continue; git pull; cd ..; done"
prop_checkCdAndBack3 = verifyNot checkCdAndBack "while [[ $PWD != / ]]; do cd ..; done"
prop_checkCdAndBack4 = verify checkCdAndBack "cd $tmp; foo; cd -"
prop_checkCdAndBack5 = verifyNot checkCdAndBack "cd ..; foo; cd .."
prop_checkCdAndBack6 = verify checkCdAndBack "for dir in */; do cd \"$dir\"; some_cmd; cd ..; done"
prop_checkCdAndBack7 = verifyNot checkCdAndBack "set -e; for dir in */; do cd \"$dir\"; some_cmd; cd ..; done"
prop_checkCdAndBack8 = verifyNot checkCdAndBack "cd tmp\nfoo\n# shellcheck disable=SC2103\ncd ..\n"
prop_checkCdAndBackZsh1 = verifyNot checkCdAndBack "#!/bin/zsh\nf() { emulate -L zsh -o err_exit; for d in */; do cd $d; foo; cd ..; done; }"
prop_checkCdAndBackZsh2 = verify checkCdAndBack "#!/bin/zsh\nf() { emulate -L zsh -o err_exit; }\nfor d in */; do cd $d; foo; cd ..; done"
checkCdAndBack params t =
    unless (shellType params /= Zsh && hasErrexit params) $ mapM_ doList $ getCommandSequences t
  where
    isCdRevert t =
        case oversimplify t of
            [_, p] -> p `elem` ["..", "-"]
            _ -> False

    getCandidate (T_Annotation _ _ x) = getCandidate x
    getCandidate (T_Pipeline id _ [x]) | x `isCommand` "cd" = return x
    getCandidate _ = Nothing

    findCdPair list =
        case list of
            (a:b:rest) ->
                if isCdRevert b && not (isCdRevert a)
                then return $ getId b
                else findCdPair (b:rest)
            _ -> Nothing

    doList list = sequence_ $ do
        cd <- findCdPair $ mapMaybe getCandidate list
        guard . not $ zshCanSuppressOption params "errexit" (hasErrexitAt params t) t
        return $ info cd 2103 "Use a ( subshell ) to avoid having to cd back."

prop_checkLoopKeywordScope1 = verify checkLoopKeywordScope "continue 2"
prop_checkLoopKeywordScope2 = verify checkLoopKeywordScope "for f; do ( break; ); done"
prop_checkLoopKeywordScope3 = verify checkLoopKeywordScope "if true; then continue; fi"
prop_checkLoopKeywordScope4 = verifyNot checkLoopKeywordScope "while true; do break; done"
prop_checkLoopKeywordScope5 = verify checkLoopKeywordScope "if true; then break; fi"
prop_checkLoopKeywordScope6 = verify checkLoopKeywordScope "while true; do true | { break; }; done"
prop_checkLoopKeywordScope7 = verifyNot checkLoopKeywordScope "#!/bin/ksh\nwhile true; do true | { break; }; done"
prop_checkLoopKeywordScope8 = verify checkLoopKeywordScope "f() { continue; }"
prop_checkLoopKeywordScopeZsh1 = verifyNot checkLoopKeywordScope "#!/bin/zsh\nf() { continue; }"
prop_checkLoopKeywordScopeZsh2 = verify checkLoopKeywordScope "#!/bin/zsh\nif true; then break; fi"
checkLoopKeywordScope params t |
        Just name <- getCommandName t, name `elem` ["continue", "break"] =
    if any isLoop path
    then case map subshellType $ filter (not . isFunction) path of
        Just str:_ -> warn (getId t) 2106 $
            "This only exits the subshell caused by the " ++ str ++ "."
        _ -> return ()
    else case path of
        -- breaking at a source/function invocation is an abomination. Let's ignore it.
        -- zsh: it applies to the loop that calls the function
        h:_ | isFunction h && shellType params == Zsh -> return ()
        h:_ | isFunction h -> err (getId t) 2104 $ "In functions, use return instead of " ++ name ++ "."
        _ -> err (getId t) 2105 $ name ++ " is only valid in loops."
  where
    path = let p = getPath (parentMap params) t in NE.filter relevant p
    subshellType t = case leadType params t of
        SubshellScope str -> return str
        _ -> Nothing
    relevant t = isLoop t || isFunction t || isJust (subshellType t)
checkLoopKeywordScope _ _ = return ()


prop_checkFunctionDeclarations1 = verify checkFunctionDeclarations "#!/bin/ksh\nfunction foo() { command foo --lol \"$@\"; }"
prop_checkFunctionDeclarations2 = verify checkFunctionDeclarations "#!/bin/dash\nfunction foo { lol; }"
prop_checkFunctionDeclarations3 = verifyNot checkFunctionDeclarations "foo() { echo bar; }"
checkFunctionDeclarations params
        (T_Function id (FunctionKeyword hasKeyword) (FunctionParentheses hasParens) _ _) =
    case shellType params of
        Bash -> return ()
        Ksh ->
            when (hasKeyword && hasParens) $
                err id 2111 "ksh does not allow 'function' keyword and '()' at the same time."
        Dash -> forSh
        BusyboxSh -> forSh
        Sh   -> forSh
        Zsh  -> return ()

    where
        forSh = do
            when (hasKeyword && hasParens) $
                warn id 2112 "'function' keyword is non-standard. Delete it."
            when (hasKeyword && not hasParens) $
                warn id 2113 "'function' keyword is non-standard. Use 'foo()' instead of 'function foo'."
checkFunctionDeclarations _ _ = return ()



prop_checkUnpassedInFunctions1 = verifyTree checkUnpassedInFunctions "foo() { echo $1; }; foo"
prop_checkUnpassedInFunctions2 = verifyNotTree checkUnpassedInFunctions "foo() { echo $1; };"
prop_checkUnpassedInFunctions3 = verifyNotTree checkUnpassedInFunctions "foo() { echo $lol; }; foo"
prop_checkUnpassedInFunctions4 = verifyNotTree checkUnpassedInFunctions "foo() { echo $0; }; foo"
prop_checkUnpassedInFunctions5 = verifyNotTree checkUnpassedInFunctions "foo() { echo $1; }; foo 'lol'; foo"
prop_checkUnpassedInFunctions6 = verifyNotTree checkUnpassedInFunctions "foo() { set -- *; echo $1; }; foo"
prop_checkUnpassedInFunctions7 = verifyTree checkUnpassedInFunctions "foo() { echo $1; }; foo; foo;"
prop_checkUnpassedInFunctions8 = verifyNotTree checkUnpassedInFunctions "foo() { echo $((1)); }; foo;"
prop_checkUnpassedInFunctions9 = verifyNotTree checkUnpassedInFunctions "foo() { echo $(($b)); }; foo;"
prop_checkUnpassedInFunctions10 = verifyNotTree checkUnpassedInFunctions "foo() { echo $!; }; foo;"
prop_checkUnpassedInFunctions11 = verifyNotTree checkUnpassedInFunctions "foo() { bar() { echo $1; }; bar baz; }; foo;"
prop_checkUnpassedInFunctions12 = verifyNotTree checkUnpassedInFunctions "foo() { echo ${!var*}; }; foo;"
prop_checkUnpassedInFunctions13 = verifyNotTree checkUnpassedInFunctions "# shellcheck disable=SC2120\nfoo() { echo $1; }\nfoo\n"
prop_checkUnpassedInFunctions14 = verifyTree checkUnpassedInFunctions "foo() { echo $#; }; foo"
prop_checkUnpassedInFunctions15 = verifyNotTree checkUnpassedInFunctions "foo() { echo ${1-x}; }; foo"
prop_checkUnpassedInFunctions16 = verifyNotTree checkUnpassedInFunctions "foo() { echo ${1:-x}; }; foo"
prop_checkUnpassedInFunctions17 = verifyNotTree checkUnpassedInFunctions "foo() { mycommand ${1+--verbose}; }; foo"
prop_checkUnpassedInFunctions18 = verifyNotTree checkUnpassedInFunctions "foo() { if mycheck; then foo ${1?Missing}; fi; }; foo"
prop_checkUnpassedInFunctionsZsh = verifyNotTree checkUnpassedInFunctions "#!/bin/zsh\nf() {\n  () { echo \"$1\" } hello\n}\nf"
prop_checkUnpassedInFunctionsZsh2 = verifyTree checkUnpassedInFunctions "#!/bin/zsh\nf() { () { print -r -- \"$1\" } \"$1\" }\nf"
prop_checkUnpassedInFunctionsZshOptional = verifyNotTree checkUnpassedInFunctions
    "#!/bin/zsh\nf() { if (( $# )); then print -r -- \"$1\"; else print default; fi; }\nf"
prop_checkUnpassedInFunctionsZshOptionalAnd = verifyNotTree checkUnpassedInFunctions
    "#!/bin/zsh\nf() { [[ $# -ge 2 ]] && print -r -- \"$2\"; }\nf"
prop_checkUnpassedInFunctionsZshWrongArity = verifyCodesTree checkUnpassedInFunctions [2119, 2120]
    "#!/bin/zsh\nf() { if (( $# > 0 )); then print -r -- \"$2\"; fi; }\nf"
prop_checkUnpassedInFunctionsZshUnguarded = verifyTree checkUnpassedInFunctions
    "#!/bin/zsh\nf() { if (( $# )); then print -r -- \"$1\"; fi; print -r -- \"$1\"; }\nf"
prop_checkUnpassedInFunctionsZshGuardElse = verifyTree checkUnpassedInFunctions
    "#!/bin/zsh\nf() { if (( $# )); then :; else print -r -- \"$1\"; fi; }\nf"
prop_checkUnpassedInFunctionsZshShift = verifyTree checkUnpassedInFunctions
    "#!/bin/zsh\nf() { if (( $# )); then shift; print -r -- \"$1\"; fi; }\nf"
prop_checkUnpassedInFunctionsZshLexical = verifyTree checkUnpassedInFunctions
    "#!/bin/zsh\nf() { [[ $# > 10 ]] && print -r -- \"$5\"; }\nf"
prop_checkUnpassedInFunctionsBashGuard = verifyTree checkUnpassedInFunctions
    "#!/bin/bash\nf() { if (( $# )); then echo \"$1\"; fi; }\nf"
prop_checkUnpassedInFunctionsZshCompadd = verifyNotTree checkUnpassedInFunctions
    "#!/bin/zsh\nf() { _describe 'items' items || compadd \"$@\"; }\nf"
prop_checkUnpassedInFunctionsZshCompaddScalar = verifyCodesTree checkUnpassedInFunctions [2119, 2120]
    "#!/bin/zsh\nf() { compadd \"$@\" \"$1\"; }\nf"
prop_checkUnpassedInFunctionsZshCompaddMandatory = verifyTree checkUnpassedInFunctions
    "#!/bin/zsh\nf() { rm -- \"$@\"; }\nf"
prop_checkUnpassedInFunctionsBashCompadd = verifyTree checkUnpassedInFunctions
    "#!/bin/bash\nf() { compadd \"$@\"; }\nf"
prop_checkUnpassedInFunctionsZshAutoloadScalar = verifyTree checkUnpassedInFunctions
    "#autoload\nf() { print -r -- \"$1\"; }\nf"
prop_checkUnpassedInFunctionsZshForwarding = verifyNotTree checkUnpassedInFunctions
    "#!/bin/zsh\nf() { _wanted files expl file compadd $@; _describe items list \"$*\"; }\nf"
prop_checkUnpassedInFunctionsZshWrapper = verifyNotTree checkUnpassedInFunctions
    "#!/bin/zsh\nf() { helper \"$@\"; }\nrun() { f; }\nrun"
prop_checkUnpassedInFunctionsZshMain = verifyCodesTree checkUnpassedInFunctions [2119, 2120]
    "#!/bin/zsh\nmain() { helper \"$@\"; }\nmain"
prop_checkUnpassedInFunctionsZshTest = verifyNotTree checkUnpassedInFunctions
    "#!/bin/zsh\nf() { [[ $1 == -q || -z $2 ]]; case $3 in a) :;; esac; }\nf"
prop_checkUnpassedInFunctionsZshNounsetTest = verifyCodesTree checkUnpassedInFunctions [2119, 2120]
    "#!/bin/zsh\nset -u; f() { [[ -n $1 ]]; }\nf"
prop_checkUnpassedInFunctionsZshCopy = verifyNotTree checkUnpassedInFunctions
    "#!/bin/zsh\nf() { local value=$1; [[ -n $value ]]; }\nf"
prop_checkUnpassedInFunctionsZshRequiredCopy = verifyCodesTree checkUnpassedInFunctions [2119, 2120]
    "#!/bin/zsh\nf() { local value=$1; [[ -n $value ]]; rm -- \"$value\"; }\nf"
prop_checkUnpassedInFunctionsZshWhile = verifyNotTree checkUnpassedInFunctions
    "#!/bin/zsh\nf() { while (( $# )); do print -- \"$1\"; shift; done; }\nf"
prop_checkUnpassedInFunctionsZshRequiredModifier = verifyCodesTree checkUnpassedInFunctions [2119, 2120]
    "#!/bin/zsh\nf() { rm -- \"${1:?missing}\"; }\nf"
prop_checkUnpassedInFunctionsZshWidget = verifyNotTree checkUnpassedInFunctions
    "#!/bin/zsh\nf() { print -- \"$1\"; }\nzle -N w f\nf"
prop_checkUnpassedInFunctionsZshCompletionAction = verifyNotTree checkUnpassedInFunctions
    "#!/bin/zsh\nf() { print -- \"$1\"; }\nspecs=('1:thing:f'); _arguments \"${specs[@]}\"\nf"
prop_checkUnpassedInFunctionsZshSignal = verifyNotTree checkUnpassedInFunctions
    "#!/bin/zsh\nTRAPUSR1() { print -- \"$1\"; }\nTRAPUSR1"
prop_checkUnpassedInFunctionsZshForIn = verifyNotTree checkUnpassedInFunctions
    "#!/bin/zsh\nf() { if [ $# -eq 0 ]; then :; fi; for x in \"$@\"; do print $x; done; list=( \"$@\" ); }\ng() { f; }\ng"
prop_checkUnpassedInFunctionsZshAnonymous = verifyNotTree checkUnpassedInFunctions
    "#!/bin/zsh\nf() { () { print x; } \"$@\"; }\ng() { f; }\ng"
prop_checkUnpassedInFunctionsZshEmptyTest = verifyNotTree checkUnpassedInFunctions
    "#!/bin/zsh\nf() { if [[ -z $1 ]]; then print default; else print $1; fi; }\nf"
prop_checkUnpassedInFunctionsZshDefault = verifyCodesTree checkUnpassedInFunctions [2119, 2120]
    "#!/bin/zsh\nf() { cp -- \"$1\" backup; [[ ${1:-x} == x ]]; }\nf"
prop_checkUnpassedInFunctionsZshWrongBranch = verifyCodesTree checkUnpassedInFunctions [2119, 2120]
    "#!/bin/zsh\nf() { if [[ -z $1 ]]; then cp -- \"$1\" backup; fi; }\nf"
prop_checkUnpassedInFunctionsZshDefaultTooLate = verifyCodesTree checkUnpassedInFunctions [2119, 2120]
    "#!/bin/zsh\nf() { local path=$1; cat -- \"$path\"; path=${path:-default}; }\nf"
prop_checkUnpassedInFunctionsZshAlternativeIsNotDefault = verifyCodesTree checkUnpassedInFunctions [2119, 2120]
    "#!/bin/zsh\nf() { local patharg=$1; patharg=${patharg:+default}; cat -- \"$patharg\"; }\nf"
prop_checkUnpassedInFunctionsZshDefaultNounset = verifyCodesTree checkUnpassedInFunctions [2119, 2120]
    "#!/bin/zsh\nset -u; f() { local patharg=$1; patharg=${patharg:-default}; cat -- \"$patharg\"; }\nf"
prop_checkUnpassedInFunctionsZshLocalDefault = verifyNotTree checkUnpassedInFunctions
    "#!/bin/zsh\nf() { local mode=$1; mode=${mode:-x}; print $mode; }\nf"
prop_checkUnpassedInFunctionsZshLaterDefault = verifyNotTree checkUnpassedInFunctions
    "#!/bin/zsh\nf() { local mode=$1; $ENABLED || return; if $X; then mode=opp; fi; mode=${mode:-x}; print $mode; }\nf"
prop_checkUnpassedInFunctionsZshDefaultEachTime = verifyNotTree checkUnpassedInFunctions
    "#!/bin/zsh\nf() { local mode=$1; if $X; then mode=opp; fi; case \"${mode:-$Y}\" in a) :;; esac; }\nf"
prop_checkUnpassedInFunctionsZshForwarded = verifyNotTree checkUnpassedInFunctions
    "#!/bin/zsh\ng() { print ${1:-x}; }; f() { g $1; }\nf"
prop_checkUnpassedInFunctionsZshForwardedRequired = verifyCodesTree checkUnpassedInFunctions [2119, 2120]
    "#!/bin/zsh\ng() { cat -- \"$1\"; }; f() { g $1; }\nf"
prop_checkUnpassedInFunctionsZshForwardedRedirection = verifyCodesTree checkUnpassedInFunctions [2119, 2120]
    "#!/bin/zsh\ng() { :; }; f() { g > $1; }\nf"
prop_checkUnpassedInFunctionsZshForwardedNounset = verifyCodesTree checkUnpassedInFunctions [2119, 2120]
    "#!/bin/zsh\nset -u; g() { print ${1:-x}; }; f() { g $1; }\nf"
prop_checkUnpassedInFunctionsZshForwardedRequiredModifier = verifyCodesTree checkUnpassedInFunctions [2119, 2120]
    "#!/bin/zsh\ng() { print ${1:-x}; }; f() { g ${1:?missing}; }\nf"
prop_checkUnpassedInFunctionsZshBranchDefault = verifyCodesTree checkUnpassedInFunctions [2119, 2120]
    "#!/bin/zsh\nf() { local patharg=$1; if ready; then patharg=${patharg:-default}; fi; cat -- \"$patharg\"; }\nf"
prop_checkUnpassedInFunctionsZshForwardedCommand = verifyCodesTree checkUnpassedInFunctions [2119, 2120]
    "#!/bin/zsh\nf() { grep $1 file; }\nf"
prop_checkUnpassedInFunctionsZshService = verifyCodesTree checkUnpassedInFunctions [2119, 2120]
    "#!/bin/zsh\nf() { local service=$1; print $service; }\nf"
prop_checkUnpassedInFunctionsZshOtherTest = verifyCodesTree checkUnpassedInFunctions [2119, 2120]
    "#!/bin/zsh\nf() { [[ -z $2 ]] && print $1; }\nf"
prop_checkUnpassedInFunctionsZshLiteralCallback = verifyCodesTree checkUnpassedInFunctions [2119, 2120]
    "#!/bin/zsh\nf() { rm -- \"$1\"; }\nzstyle ':completion:*' description f\nprint '1:thing:f'\nf"
checkUnpassedInFunctions params root =
    execWriter $ mapM_ warnForGroup referenceGroups
  where
    functionMap :: Map.Map String Token
    functionMap = Map.fromList $ mapMaybe findFunction functionsWithFlow
    functionsWithFlow =
        [(name, fn, getVariableFlow params body)
        | fn@(T_Function _ _ _ name body) <- execWriter $ doAnalysis (tell . (:[])) root]

    findFunction (name, t, flow)
        | any (isPositionalReference True t flow) flow && not (any isPositionalAssignment flow)
        , not (zsh && name `S.member` callbackNames)
        = return (name,t)
    findFunction _ = Nothing

    isPositionalAssignment x =
        case x of
            Assignment (_, _, str, _) -> isPositional str
            _ -> False

    isPositionalReference allowForwarding function flow x =
        case x of
            Reference (_, t, str) -> isPositional str && t `isDirectChildOf` function
                && not (hasDefaultValue t || zsh && (optionalArgumentUse function t str
                    || optionalForwarding function t str || optionalTest t str || testOnlyLocal flow t str
                    || optionalList function t str || isCount t str || hasLocalDefault t str
                    || (allowForwarding && isForwarded t str) || hasFirstDefault flow t str))
            _ -> False

    zsh = shellType params == Zsh
    tree = parentMap params

    callbackNames = S.union zshSignalTrapFunctions $ S.fromList $ execWriter $ doAnalysis (tell . callbacks) root
    callbacks node@(T_SimpleCommand _ _ argv) =
        case map getLiteralString (dropWhile ((`elem` zshPrecommandModifiers) . getLiteralStringDef "") argv) of
            [Just "zle", Just "-N", Just widget] -> [widget]
            [Just "zle", Just "-N", _, Just function] -> [function]
            Just "zle":Just "-C":_:_:Just function:_ -> [function]
            Just "compdef":Just function:_ | not ("-" `isPrefixOf` function), '=' `notElem` function -> [function]
            [Just "zstyle", _, Just "cache-policy", Just function] -> [function]
            [Just "add-zsh-hook", Just hook, Just function]
                | hook `elem` ["preexec", "zshaddhistory", "zsh_directory_name"] -> [function]
            _ -> mapMaybe (listToMaybe . words) $ completionActions node
    callbacks _ = []
    completionActions = fst . zshCompletionSpecs params False

    -- Preserve forwarding through possible script entry points and commands
    -- such as rm that would fail if given only an empty argument list.
    optionalForwarding function t ref = fromMaybe False $ do
        guard $ ref `elem` ["@", "*"]
        T_DollarBraced _ _ body <- return t
        guard $ getLiteralString body == Just ref
        command <- getClosestCommand tree t
        _:args <- getCommandArgv command
        guard $ any (soleExpansion t) args
        let name = fromMaybe "" (getCommandBasename command)
            completion = name `elem` ["_wanted", "_requested", "_describe", "_values", "_arguments", "_alternative", "compadd", "zle"]
            needsOperands = name `elem` ["rm", "rmdir", "mv", "cp", "mkdir", "touch", "ln", "chmod", "chown"]
            scriptEntry = hasShebang root && S.member (functionName function) topLevelCalls
        return $ completion || not (needsOperands || scriptEntry)

    -- for x in "$@", list=("$@") and the arguments of an anonymous function
    -- are fine without any
    optionalList function t ref = ref `elem` ["@", "*"] && not (hasShebang root && S.member (functionName function) topLevelCalls) &&
        case drop 1 . dropWhile isQuotes' . NE.toList $ getPath tree t of
            T_ForIn {} : _ -> True
            T_Array {} : _ -> True
            T_AnonymousFunction {} : _ -> True
            _ -> False
      where
        isQuotes' x = case x of
            T_DoubleQuoted {} -> True
            T_DollarBraced {} -> True
            _ -> False

    -- A function that asks for $# in a test knows that there may be none
    isCount t ref = ref == "#" && any isTest (takeWhile (not . isFunction) . NE.toList $ getPath tree t)
      where
        isTest x = case x of
            T_Condition {} -> True
            T_Arithmetic {} -> True
            _ -> False

    -- An unquoted operand can disappear. Check the callee without making
    -- recursive assumptions about any further forwarding it does.
    isForwarded t ref = isNativeZsh params && not (unsetsZshUnset params) && barePositional t ref && fromMaybe False (do
        word@(T_NormalWord _ [part]) <- Map.lookup (getId t) tree
        guard $ getId part == getId t
        [cmd, arg] <- getClosestCommand tree t >>= getCommandArgv
        guard $ getId word == getId arg
        name <- getUnquotedLiteral cmd
        return $ not (Map.member name aliasNames) && Map.findWithDefault False name acceptsNoArgs)
    barePositional (T_DollarBraced _ _ body) ref = all isDigit ref && getLiteralString body == Just ref
    barePositional _ _ = False
    aliasNames = aliases root
    acceptsNoArgs = LazyMap.map accepts $ Map.fromListWith (++)
        [(name, [(fn, flow)]) | (name, fn, flow) <- functionsWithFlow]
      where
        accepts [(fn, flow)] = not $ any (isPositionalReference False fn flow) flow
        accepts _ = False

    -- Either all reads give the local a default, or its first read stores
    -- a fallback unconditionally in the statement list of the local copy.
    hasFirstDefault flow t ref = fromMaybe False $ do
        guard $ barePositional t ref && not (unsetsZshUnset params)
        copy@(T_Assignment _ Assign name [] value) <- find isCopy $ NE.drop 1 $ getPath tree t
        guard $ soleExpansion t value
        T_Redirecting _ [] (T_SimpleCommand _ [] [cmd, arg]) <- getClosestCommand tree copy
        guard $ getLiteralString cmd == Just "local" && getId arg == getId copy
        uses@(first:_) <- return [x | Reference (_, x, name') <- flow, name' == name]
        return $ all hasFallback uses || hasFallback first && writesFallback copy name first
      where
        isCopy T_Assignment {} = True
        isCopy _ = False
        hasFallback x = case x of
            T_DollarBraced _ _ word ->
                let modifier = getBracedModifier (concat $ oversimplify word)
                in any (\prefix -> maybe False (not . null) (stripPrefix prefix modifier)) ["-", ":-"]
            _ -> False
        writesFallback copy name first = fromMaybe False $ do
            assignment@(T_Assignment _ Assign destination [] rhs) <- find isCopy $ NE.drop 1 $ getPath tree first
            guard $ destination == name && soleExpansion first rhs
            T_Redirecting _ [] (T_SimpleCommand _ [written] []) <- getClosestCommand tree assignment
            guard $ getId written == getId assignment
            let statement token = listToMaybe [pipe | pipe@T_Pipeline {} <- NE.toList $ getPath tree token]
            (copyList, copyIndex) <- statement copy >>= \pipe -> Map.lookup (getId pipe) statementLocations
            (defaultList, defaultIndex) <- statement assignment >>= \pipe -> Map.lookup (getId pipe) statementLocations
            return $ copyList == defaultList && copyIndex < defaultIndex

    statementLocations = Map.fromList . execWriter $ doAnalysis (\block -> tell
        [ (getId statement, ((getId block, listIndex), index))
        | (listIndex, statements) <- zip [0 :: Int ..] (getCommandSequences block)
        , (index, statement) <- zip [0 :: Int ..] statements ]) root

    -- Accept a copy immediately defaulted by a second assignment in the
    -- same statement list. An unrelated or later default is insufficient.
    hasLocalDefault t ref = fromMaybe False $ do
        guard $ all isDigit ref && not (unsetsZshUnset params)
        assignment@(T_Assignment _ Assign name [] value) <- find isCopy $ NE.drop 1 $ getPath tree t
        guard $ soleExpansion t value
        T_Redirecting _ [] (T_SimpleCommand _ [] [cmd, copy]) <- getClosestCommand tree assignment
        guard $ getLiteralString cmd == Just "local" && getId copy == getId assignment
        let path = NE.toList $ getPath tree assignment
        return $ any (defaults name) $ mapMaybe (\x -> Map.lookup (getId x) followingStatements) path
      where
        isCopy T_Assignment {} = True
        isCopy _ = False
        defaults name (T_Pipeline _ [] [T_Redirecting _ [] (T_SimpleCommand _ [T_Assignment _ Assign destination [] rhs] [])]) =
            destination == name && case getWordParts rhs of
                [T_DollarBraced _ _ word] ->
                    let text = concat $ oversimplify word
                    in getBracedReference text == name && any (`isPrefixOf` getBracedModifier text) ["-", ":-"]
                _ -> False
        defaults _ _ = False

    followingStatements = Map.fromList [(getId prev, next) | (prev, next) <- adjacentStatements root]

    functionName (T_Function _ _ _ name _) = name
    functionName _ = ""
    topLevelCalls = S.fromList $ execWriter $ doAnalysis (tell . topLevelCall) root
    topLevelCall node@(T_SimpleCommand _ _ [cmd])
        | not (any functionScope (NE.drop 1 $ getPath tree node)) = maybeToList $ getLiteralString cmd
    topLevelCall _ = []
    functionScope T_AnonymousFunction {} = True
    functionScope t = isFunction t

    soleExpansion t word = map getId (getWordParts word) == [getId t]

    -- A string test or case can dispatch on the empty string. A file test
    -- or an expansion used as a pattern can need a real operand.
    optionalTest t ref = ref /= "#" && not (unsetsZshUnset params) && any test (NE.drop 1 $ getPath tree t)
      where
        test (TC_Unary _ DoubleBracket op arg) = op `elem` ["-z", "-n"] && soleExpansion t arg
        test (TC_Binary _ DoubleBracket op lhs _) =
            op `elem` ["=", "==", "!=", "=~"] && soleExpansion t lhs
        test (T_CaseExpression _ word _) = soleExpansion t word
        test _ = False

    testOnlyLocal flow t ref = fromMaybe False $ do
        guard $ all isDigit ref
        assignment@(T_Assignment _ Assign name [] value) <- find isCopy $ NE.drop 1 $ getPath tree t
        guard $ soleExpansion t value
        [_] <- return [target | Assignment (_, target, name', source) <- flow,
                               name' == name, isTrueAssignmentSource source]
        cmd:args <- getClosestCommand tree assignment >>= getCommandArgv
        guard $ getLiteralString cmd == Just "local" && not (any isFlag args)
        let uses = [place | Reference (_, place, name') <- flow, name' == name]
        return $ not (null uses) && all (flip optionalTest name) uses
      where
        isCopy T_Assignment {} = True
        isCopy _ = False

    -- An arity test deliberately chooses behavior for calls without
    -- arguments. Trust only its true branch and the first command there,
    -- before anything such as shift has a chance to change the arguments.
    optionalArgumentUse function t ref = any guarded parents
      where
        tree = parentMap params
        path = takeWhile ((/= getId function) . getId) $ NE.toList $ getPath tree t
        parents = zip path (drop 1 path)
        guarded (child, T_AndIf _ condition yes) =
            covers child condition [yes] || checksNonempty child "-n" condition [yes]
        guarded (child, T_IfExpression _ branches no) =
            or [covers child condition yes || checksNonempty child "-n" condition yes | ([condition], yes) <- branches]
            || case branches of
                [([condition], _)] -> checksNonempty child "-z" condition no
                _ -> False
        guarded (child, T_WhileExpression _ [condition] body) = zsh && covers child condition body
        guarded _ = False

        covers child condition yes = fromMaybe False $ do
            needed <- minimumArgs condition
            return $ if ref == "#"
                then getId child == getId condition
                else case (reads ref :: [(Integer, String)], yes) of
                    ([(index, "")], first@(T_Pipeline _ [] [cmd@(T_Redirecting _ [] _)]):_) ->
                        index > 0 && index <= needed && ref == show index && getId first == getId child
                            && fmap getId (getClosestCommand tree t) == Just (getId cmd)
                    _ -> False

        -- A bare positional parameter tested for nonemptiness has a value
        -- in the matching branch, until another command can change it.
        checksNonempty child expected condition statements =
            not (unsetsZshUnset params) && all isDigit ref && case statements of
                first@(T_Pipeline _ [] [cmd@(T_Redirecting _ [] _)]):_ ->
                    getId first == getId child
                        && fmap getId (getClosestCommand tree t) == Just (getId cmd)
                        && isEmptyTest condition
                _ -> False
          where
            isEmptyTest (T_Pipeline _ [] [command]) = isEmptyTest command
            isEmptyTest (T_Redirecting _ [] command) = isEmptyTest command
            isEmptyTest (T_Condition _ _ _ (TC_Unary _ _ op word)) =
                op == expected && case getWordParts word of
                    [T_DollarBraced _ _ body] -> getLiteralString body == Just ref
                    _ -> False
            isEmptyTest _ = False

        minimumArgs (T_Pipeline _ [] [command]) = minimumArgs command
        minimumArgs (T_Redirecting _ [] command) = minimumArgs command
        minimumArgs (T_Arithmetic _ (TA_Sequence _ [expression])) =
            case expression of
                TA_Binary _ op lhs rhs -> threshold op lhs rhs
                _ | isCount expression -> Just 1
                _ -> Nothing
        minimumArgs (T_Condition _ DoubleBracket _ (TC_Binary _ _ op lhs rhs))
            | op `elem` ["-gt", "-ge", "-eq", "-ne"] = threshold op lhs rhs
        minimumArgs _ = Nothing

        threshold op lhs rhs = do
            guard $ isCount lhs
            value <- getLiteralString rhs
            [(n, "")] <- return (reads value :: [(Integer, String)])
            guard $ value == show n
            case op of
                _ | op `elem` [">", "-gt"] && n >= 0 -> Just (n + 1)
                _ | op `elem` [">=", "-ge", "==", "-eq"] && n > 0 -> Just n
                _ | op `elem` ["!=", "-ne"] && n == 0 -> Just 1
                _ -> Nothing

        isCount token =
            case getWordParts token of
                [T_DollarBraced _ _ value] -> getLiteralString value == Just "#"
                _ -> False

    isDirectChildOf child parent = fromMaybe False $ do
        let path = NE.toList $ getPath (parentMap params) child
        function <- listToMaybe [p | (c, p) <- zip path (drop 1 path), owns c p]
        return $ getId parent == getId function
      where
        owns c p =
            case p of
                T_Function {} -> True
                -- zsh: an anonymous function has its own $1, but the words of
                -- its arguments belong to the code around it
                T_AnonymousFunction _ _ body -> getId body == getId c
                T_Script {} -> True  -- for sourced files
                _ -> False

    referenceList :: [(String, Bool, Token)]
    referenceList = execWriter $
        doAnalysis (sequence_ . checkCommand) root

    checkCommand :: Token -> Maybe (Writer [(String, Bool, Token)] ())
    checkCommand t@(T_SimpleCommand _ _ (cmd:args)) = do
        str <- getLiteralString cmd
        guard $ Map.member str functionMap
        return $ tell [(str, null args, t)]
    checkCommand _ = Nothing

    isPositional str = str == "*" || str == "@" || str == "#"
        || (all isDigit str && str /= "0" && str /= "")

    -- True if t is a variable that specifies a default value,
    -- such as ${1-x} or ${1:-x}.
    hasDefaultValue t =
        case t of
            T_DollarBraced _ True l ->
                let str = concat $ oversimplify l
                in isDefaultValueModifier $ getBracedModifier str
            _ -> False

    isDefaultValueModifier str =
        case str of
            ':':c:_ -> c `elem` handlesDefault
            c:_ -> c `elem` handlesDefault
            _ -> False
      where handlesDefault = if zsh then "-+" else "-+?"

    isArgumentless (_, b, _) = b
    referenceGroups = Map.elems $ foldr updateWith Map.empty referenceList
    updateWith x@(name, _, _) = Map.insertWith (++) name [x]

    warnForGroup group =
        -- Allow ignoring SC2120 on the function to ignore all calls
        when (all isArgumentless group && not ignoring) $ do
            mapM_ suggestParams group
            warnForDeclaration func name
        where (name, func) = getFunction group
              ignoring = shouldIgnoreCode params 2120 func

    suggestParams (name, _, thing) =
        info (getId thing) 2119 $
            "Use " ++ (e4m name) ++ " \"$@\" if function's $1 should mean script's $1."
    warnForDeclaration func name =
        warn (getId func) 2120 $
            name ++ " references arguments, but none are ever passed."

    getFunction ((name, _, _):_) =
        (name, functionMap Map.! name)


prop_checkOverridingPath1 = verify checkOverridingPath "PATH=\"$var/$foo\""
prop_checkOverridingPath2 = verify checkOverridingPath "PATH=\"mydir\""
prop_checkOverridingPath3 = verify checkOverridingPath "PATH=/cow/foo"
prop_checkOverridingPath4 = verifyNot checkOverridingPath "PATH=/cow/foo/bin"
prop_checkOverridingPath5 = verifyNot checkOverridingPath "PATH='/bin:/sbin'"
prop_checkOverridingPath6 = verifyNot checkOverridingPath "PATH=\"$var/$foo\" cmd"
prop_checkOverridingPath7 = verifyNot checkOverridingPath "PATH=$OLDPATH"
prop_checkOverridingPath8 = verifyNot checkOverridingPath "PATH=$PATH:/stuff"
checkOverridingPath _ (T_SimpleCommand _ vars []) =
    mapM_ checkVar vars
  where
    checkVar (T_Assignment id Assign "PATH" [] word)
        | not $ any (`isInfixOf` string) ["/bin", "/sbin" ] = do
            when ('/' `elem` string && ':' `notElem` string) $ notify id
            when (isLiteral word && ':' `notElem` string && '/' `notElem` string) $ notify id
        where string = concat $ oversimplify word
    checkVar _ = return ()
    notify id = warn id 2123 "PATH is the shell search path. Use another name."
checkOverridingPath _ _ = return ()

prop_checkTildeInPath1 = verify checkTildeInPath "PATH=\"$PATH:~/bin\""
prop_checkTildeInPath2 = verify checkTildeInPath "PATH='~foo/bin'"
prop_checkTildeInPath3 = verifyNot checkTildeInPath "PATH=~/bin"
prop_checkTildeInPath4 = verify checkTildeInPath "export PATH=\"$PATH:~/b\""
prop_checkTildeInPath5 = verify checkTildeInPath "export PATH=$PATH:\"~/c\""
prop_checkTildeInPath6 = verify checkTildeInPath "declare -x PATH=\"$PATH:~/d\""
prop_checkTildeInPath7 = verify checkTildeInPath "typeset -x PATH=\"$PATH:~/e\""
prop_checkTildeInPath8 = verify checkTildeInPath "f() { local PATH=\"$PATH:~/f\"; }"
-- Match T_Assignment directly so PATH=… args of export/declare/typeset/local
-- are covered, not only prefix assignments on a simple command.
checkTildeInPath _ (T_Assignment id Assign "PATH" [] (T_NormalWord _ parts))
    | any (\x -> isQuoted x && hasTilde x) parts =
        warn id 2147 "Literal tilde in PATH works poorly across programs."
  where
    hasTilde t = '~' `elem` onlyLiteralString t
    isQuoted T_DoubleQuoted {} = True
    isQuoted T_SingleQuoted {} = True
    isQuoted _ = False
checkTildeInPath _ _ = return ()

prop_checkUnsupported3 = verify checkUnsupported "#!/bin/sh\ncase foo in bar) baz ;& esac"
prop_checkUnsupported4 = verify checkUnsupported "#!/bin/ksh\ncase foo in bar) baz ;;& esac"
prop_checkUnsupported5 = verifyNot checkUnsupported "#!/bin/bash\necho \"${ ls; }\""
prop_checkUnsupportedZsh1 = verifyNot checkUnsupported "#!/bin/zsh\ncase foo in bar) baz ;| *) qux ;& esac"
prop_checkUnsupportedZsh2 = verify checkUnsupported "#!/bin/zsh\necho \"${ ls; }\""
prop_checkUnsupportedZsh3 = verifyCodes checkUnsupported [2127] "#!/bin/zsh\nx=${| REPLY=1 }"
prop_checkUnsupported6 = verify checkUnsupported "#!/bin/ash\necho \"${ ls; }\""
checkUnsupported params t =
    unless (null support || (shellType params `elem` support) || zshSupports) $
        if isZshNoFork then reportZsh else report name
 where
    (name, support) = shellSupport t
    -- zsh has ;& and spells ;;& as ;|
    zshSupports = shellType params == Zsh &&
        case t of
            T_CaseExpression {} -> True
            _ -> False
    -- These are new in zsh 5.10, and zsh 5.9 still says "bad substitution"
    isZshNoFork = case t of
        T_DollarBraceCommandExpansion _ expansion _ -> expansion `elem` [ZshReply, ZshCapture]
        _ -> False
    reportZsh = warn (getId t) 2127 "${ ..; } and ${| ..; } need zsh 5.10 or newer. zsh 5.9 says 'bad substitution'."
    report s = err (getId t) 2127 $
        "To use " ++ s ++ ", specify #!/usr/bin/env " ++
            (intercalate " or " . map (map toLower . show) $ support)

-- TODO: Move more of these checks here
shellSupport t =
  case t of
    T_CaseExpression _ _ list -> forCase (map (\(a,_,_) -> a) list)
    T_DollarBraceCommandExpansion {} -> ("${ ..; } command expansion", [Bash, Ksh])
    _ -> ("", [])
  where
    forCase seps | CaseContinue `elem` seps = ("cases with ;;&", [Bash])
    forCase seps | CaseFallThrough `elem` seps = ("cases with ;&", [Bash, Ksh])
    forCase _ = ("", [])


groupWith f = groupBy ((==) `on` f)

prop_checkMultipleAppends1 = verify checkMultipleAppends "foo >> file; bar >> file; baz >> file;"
prop_checkMultipleAppends2 = verify checkMultipleAppends "foo >> file; bar | grep f >> file; baz >> file;"
prop_checkMultipleAppends3 = verifyNot checkMultipleAppends "foo < file; bar < file; baz < file;"
checkMultipleAppends params t =
    mapM_ checkList $ getCommandSequences t
  where
    checkList list =
        mapM_ checkGroup (groupWith (fmap fst) $ map getTarget list)
    checkGroup (Just (_,id):_:_:_) =
        style id 2129
            "Consider using { cmd1; cmd2; } >> file instead of individual redirects."
    checkGroup _ = return ()
    getTarget (T_Annotation _ _ t) = getTarget t
    getTarget (T_Pipeline _ _ args@(_:_)) = getTarget (last args)
    getTarget (T_Redirecting id list _) = do
        file <- mapMaybe getAppend list !!! 0
        return (file, id)
    getTarget _ = Nothing
    getAppend (T_FdRedirect _ _ (T_IoFile _ T_DGREAT {} f)) = return f
    getAppend _ = Nothing


prop_checkSuspiciousIFS1 = verify checkSuspiciousIFS "IFS=\"\\n\""
prop_checkSuspiciousIFS2 = verifyNot checkSuspiciousIFS "IFS=$'\\t'"
prop_checkSuspiciousIFS3 = verify checkSuspiciousIFS "IFS=' \\t\\n'"
checkSuspiciousIFS params (T_Assignment _ _ "IFS" [] value) =
    mapM_ check $ getLiteralString value
  where
    hasDollarSingle = shellType params == Bash || shellType params == Ksh
    n = if hasDollarSingle then  "$'\\n'" else "'<literal linefeed here>'"
    t = if hasDollarSingle then  "$'\\t'" else "\"$(printf '\\t')\""
    check value =
        case value of
            "\\n" -> suggest n
            "\\t" -> suggest t
            x | '\\' `elem` x -> suggest2 "a literal backslash"
            x | 'n' `elem` x -> suggest2 "the literal letter 'n'"
            x | 't' `elem` x -> suggest2 "the literal letter 't'"
            _ -> return ()
    suggest r = warn (getId value) 2141 $ "This backslash is literal. Did you mean IFS=" ++ r ++ " ?"
    suggest2 desc = warn (getId value) 2141 $ "This IFS value contains " ++ desc ++ ". For tabs/linefeeds/escapes, use $'..', literal, or printf."
checkSuspiciousIFS _ _ = return ()


prop_checkGrepQ1 = verify checkShouldUseGrepQ "[[ $(foo | grep bar) ]]"
prop_checkGrepQ2 = verify checkShouldUseGrepQ "[ -z $(fgrep lol) ]"
prop_checkGrepQ3 = verify checkShouldUseGrepQ "[ -n \"$(foo | zgrep lol)\" ]"
prop_checkGrepQ4 = verifyNot checkShouldUseGrepQ "[ -z $(grep bar | cmd) ]"
prop_checkGrepQ5 = verifyNot checkShouldUseGrepQ "rm $(ls | grep file)"
prop_checkGrepQ6 = verifyNot checkShouldUseGrepQ "[[ -n $(pgrep foo) ]]"
checkShouldUseGrepQ params t =
    sequence_ $ case t of
        TC_Nullary id _ token -> check id True token
        TC_Unary id _ "-n" token -> check id True token
        TC_Unary id _ "-z" token -> check id False token
        _ -> fail "not check"
  where
    check id bool token = do
        name <- getFinalGrep token
        let op = if bool then "-n" else "-z"
        let flip = if bool then "" else "! "
        return . style id 2143 $
            "Use " ++ flip ++ name ++ " -q instead of " ++
                "comparing output with [ " ++ op ++ " .. ]."

    getFinalGrep t = do
        cmds <- getPipeline t
        guard . not . null $ cmds
        name <- getCommandBasename $ last cmds
        guard . isGrep $ name
        return name
    getPipeline t =
        case t of
            T_NormalWord _ [x] -> getPipeline x
            T_DoubleQuoted _ [x] -> getPipeline x
            T_DollarExpansion _ [x] -> getPipeline x
            T_Pipeline _ _ cmds -> return cmds
            _ -> fail "unknown"
    isGrep = (`elem` ["grep", "egrep", "fgrep", "bz3grep", "bzgrep", "xzgrep", "zgrep", "zipgrep", "zstdgrep"])

prop_checkTestArgumentSplitting1 = verify checkTestArgumentSplitting "[ -e *.mp3 ]"
prop_checkTestArgumentSplitting2 = verifyNot checkTestArgumentSplitting "[[ $a == *b* ]]"
prop_checkTestArgumentSplitting3 = verify checkTestArgumentSplitting "[[ *.png == '' ]]"
prop_checkTestArgumentSplitting4 = verify checkTestArgumentSplitting "[[ foo == f{o,oo,ooo} ]]"
prop_checkTestArgumentSplitting5 = verify checkTestArgumentSplitting "[[ $@ ]]"
prop_checkTestArgumentSplitting6 = verify checkTestArgumentSplitting "[ -e $@ ]"
prop_checkTestArgumentSplitting7 = verify checkTestArgumentSplitting "[ $@ == $@ ]"
prop_checkTestArgumentSplitting8 = verify checkTestArgumentSplitting "[[ $@ = $@ ]]"
prop_checkTestArgumentSplitting9 = verifyNot checkTestArgumentSplitting "[[ foo =~ bar{1,2} ]]"
prop_checkTestArgumentSplitting10 = verifyNot checkTestArgumentSplitting "[ \"$@\" ]"
prop_checkTestArgumentSplitting11 = verify checkTestArgumentSplitting "[[ \"$@\" ]]"
prop_checkTestArgumentSplitting12 = verify checkTestArgumentSplitting "[ *.png ]"
prop_checkTestArgumentSplitting13 = verify checkTestArgumentSplitting "[ \"$@\" == \"\" ]"
prop_checkTestArgumentSplitting14 = verify checkTestArgumentSplitting "[[ \"$@\" == \"\" ]]"
prop_checkTestArgumentSplitting15 = verifyNot checkTestArgumentSplitting "[[ \"$*\" == \"\" ]]"
prop_checkTestArgumentSplitting16 = verifyNot checkTestArgumentSplitting "[[ -v foo[123] ]]"
prop_checkTestArgumentSplitting17 = verifyNot checkTestArgumentSplitting "#!/bin/ksh\n[ -e foo* ]"
prop_checkTestArgumentSplitting18 = verify checkTestArgumentSplitting "#!/bin/ksh\n[ -d foo* ]"
prop_checkTestArgumentSplitting19 = verifyNot checkTestArgumentSplitting "[[ var[x] -eq 2*3 ]]"
prop_checkTestArgumentSplitting20 = verify checkTestArgumentSplitting "[ var[x] -eq 2 ]"
prop_checkTestArgumentSplitting21 = verify checkTestArgumentSplitting "[ 6 -eq 2*3 ]"
prop_checkTestArgumentSplittingZsh = verifyNot checkTestArgumentSplitting "#!/bin/zsh\nif [[ -prefix 1 (f|ht)tp:// ]]; then :; fi\n[[ -prefix *.txt ]]"
prop_checkTestArgumentSplittingZsh2 = verify checkTestArgumentSplitting "#!/bin/zsh\n[[ -e *.txt ]]"
prop_checkTestArgumentSplittingZsh3 = verifyNot checkTestArgumentSplitting "#!/bin/zsh\nsetopt extendedglob\n[[ -n *.pl(#qN^/) || -n $1(#qmw+1N) ]]"
prop_checkTestArgumentSplittingZsh4 = verify checkTestArgumentSplitting "#!/bin/zsh\n[[ -n OPTS[opt_-q] ]]"
prop_checkTestArgumentSplittingZsh5 = verify checkTestArgumentSplitting "#!/bin/zsh\nsetopt extendedglob\n[[ -f *.log(#qN) ]]"
prop_checkTestArgumentSplittingZsh6 = verifyNot checkTestArgumentSplitting "#!/bin/zsh\nsetopt extendedglob\n[[ -f *.log(#qN[1]) && -d *(#qN/Y1) ]]"
prop_checkTestArgumentSplittingZshTenMatches = verify checkTestArgumentSplitting "#!/bin/zsh\nsetopt extendedglob\n[[ -f *.log(#qNY10) ]]"
prop_checkTestArgumentSplittingZshQualifierPayload = verify checkTestArgumentSplitting
    "#!/bin/zsh\nsetopt extendedglob\n[[ -f *.log(#qNe:'true Y1':) ]]"
prop_checkTestArgumentSplittingZsh7 = verify checkTestArgumentSplitting "#!/bin/zsh\n[[ -n *.log(#qN) ]]"
prop_checkTestArgumentSplittingZsh8 = verifyNot checkTestArgumentSplitting "# shellcheck shell=zsh\n[[ -n *.log(#qN) ]]"
prop_checkTestArgumentSplittingZsh10 = verifyNot checkTestArgumentSplitting "#!/bin/zsh\n[[ ! $as =~ ^(${(j:|:)candidates[@]})$ ]]"
prop_checkTestArgumentSplittingZsh11 = verifyNot checkTestArgumentSplitting "#!/bin/zsh\n[[ ${@: -1} == /* ]] || [[ $@[len] == -* ]]"
prop_checkTestArgumentSplittingZsh16 = verifyNot checkTestArgumentSplitting "#!/bin/zsh\n[ ${map[@]:0:1} = 'bindkey' ]"
prop_checkTestArgumentSplittingZsh17 = verify checkTestArgumentSplitting "#!/bin/zsh\n[ ${map[@]:0:2} = 'bindkey' ]"
prop_checkTestArgumentSplittingZsh12 = verify checkTestArgumentSplitting "#!/bin/zsh\n[[ ${@: -2} == /* ]]"
prop_checkTestArgumentSplittingZsh13 = verify checkTestArgumentSplitting "#!/bin/zsh\n[[ ${(o)list[@]} == a ]]"
prop_checkTestArgumentSplittingZsh14 = verifyNot checkTestArgumentSplitting "#!/bin/zsh\nsetopt extendedglob\n[[ $dump(#qNmh-20) ]] || [[ $v(#qN/) == a ]]"
prop_checkTestArgumentSplittingZsh15 = verify checkTestArgumentSplitting "#!/bin/zsh\nsetopt extendedglob\n[[ *.zwc ]]"
prop_checkTestArgumentSplittingZsh9 = verifyNot checkTestArgumentSplitting "#!/bin/zsh\nsetopt extendedglob\n[[ -f ${target}(#qNm-30) ]]"
prop_checkTestArgumentSplittingZshScalar1 = verifyNot checkTestArgumentSplitting "#!/bin/zsh\nf() { local tag=$(git describe); [[ ${tag[@]:0:4} == tags ]]; }"
prop_checkTestArgumentSplittingZshScalar2 = verify checkTestArgumentSplitting "#!/bin/zsh\nf() { local tag=$(git describe); tag=(a b); [[ ${tag[@]:0:4} == tags ]]; }"
prop_checkTestArgumentSplittingZshScalar3 = verify checkTestArgumentSplitting "#!/bin/zsh\n[[ ${list[@]:0:4} == tags ]]"
prop_checkTestArgumentSplittingZshScalar4 = verify checkTestArgumentSplitting "#!/bin/zsh\n[[ -n \"${marks[@]}\" ]]"
prop_checkTestArgumentSplittingZshScalar5 = verify checkTestArgumentSplitting "#!/bin/zsh\nf() { local reply; g; [[ ${reply[@]} == x ]]; }"
prop_checkTestArgumentSplittingZshScalar6 = verifyNot checkTestArgumentSplitting "#!/bin/zsh\nf() { local -a tag; tag=$(cmd); [[ -n ${tag[@]:0:4} ]]; }"
prop_checkTestArgumentSplittingZshScalar7 = verify checkTestArgumentSplitting "#!/bin/zsh\nf() { local tag=x; }\nsource ./array.zsh\n[[ ${tag[@]} == x ]]"
prop_checkTestArgumentSplittingZshScalar8 = verify checkTestArgumentSplitting "#!/bin/zsh\nf() { local tag=x; source ./array.zsh; [[ ${tag[@]} == x ]]; }"
prop_checkTestArgumentSplittingZshScalar9 = verifyNot checkTestArgumentSplitting "#!/bin/zsh\nf() { local tag=$(cmd); if [[ -n $tag ]] && [[ $tag =~ [0-9] ]] && [[ ${tag[@]:0:4} == tags ]]; then :; fi; }"
prop_checkTestArgumentSplittingZshScalar10 = verify checkTestArgumentSplitting "#!/bin/zsh\nf() { local tag=x; populate && [[ ${tag[@]} == x ]]; }"
prop_checkTestArgumentSplittingZshScalar11 = verify checkTestArgumentSplitting "#!/bin/zsh\nf() { [[ ${tag[@]} == x ]]; local tag=x; }"
-- builtin emulate also sets options
prop_checkTestArgumentSplittingZshBuiltinEmulate = verifyNot checkTestArgumentSplitting "#!/bin/zsh\nf() {\nbuiltin emulate -L zsh -o extendedglob\n[[ -f $DIR/*[^~](#qNY1.,@) ]]\n}"
checkTestArgumentSplitting :: Parameters -> Token -> Writer [TokenComment] ()
checkTestArgumentSplitting params t =
    case t of
        -- zsh: the arguments of module conditions like -prefix are patterns
        TC_Unary _ _ op _ | isZshModuleCondition params op -> return ()
        TC_Binary _ _ op _ _ | isZshModuleCondition params op -> return ()
        -- zsh: a (#q...) glob qualifier makes [[ ]] expand the glob
        -- With several matches, a file test like -f sees them joined into one
        -- word, so only -n and -z, or a qualifier keeping one match, are fine.
        TC_Unary _ DoubleBracket op token | isZshGlobQualified params token
            && (op `elem` ["-n", "-z"] || isZshSingleMatch token) -> return ()
        (TC_Unary _ typ op token) | isGlob token ->
            if op == "-v"
            then
                when (typ == SingleBracket) $
                    err (getId token) 2208 $
                      "Use [[ ]] or quote arguments to -v to avoid glob expansion."
            else
                if (typ == SingleBracket && shellType params == Ksh)
                then
                    -- Ksh appears to stop processing after unrecognized tokens, so operators
                    -- will effectively work with globs, but only the first match.
                    when (op `elem` [['-', c] | c <- "bcdfgkprsuwxLhNOGRS" ]) $
                        warn (getId token) 2245 $
                            op ++ " only applies to the first expansion of this glob. Use a loop to check any/all."
                else
                    err (getId token) 2144 $
                       op ++ " doesn't work with globs. Use a for loop."

        (TC_Nullary _ typ token) -> do
            checkBraces typ token
            checkGlobs typ token
            when (typ == DoubleBracket) $
                checkArrays typ token

        (TC_Unary _ typ op token) -> checkAll typ token

        (TC_Binary _ typ op lhs rhs) | op `elem` arithmeticBinaryTestOps ->
            if typ == DoubleBracket
            then
                mapM_ (\c -> do
                        checkArrays typ c
                        checkBraces typ c) [lhs, rhs]
            else
                mapM_ (\c -> do
                        checkNumericalGlob typ c
                        checkArrays typ c
                        checkBraces typ c) [lhs, rhs]

        (TC_Binary _ typ op lhs rhs) ->
            if op `elem` ["=", "==", "!=", "=~"]
            then do
                checkAll typ lhs
                checkArrays typ rhs
                checkBraces typ rhs
            else mapM_ (checkAll typ) [lhs, rhs]
        _ -> return ()
  where
    checkAll typ token = do
        checkArrays typ token
        checkBraces typ token
        checkGlobs typ token

    checkArrays typ token =
        when (any isArrayExpansion (getWordParts token)
                && not (isZshElement params token || isZshJoined params token || isZshScalarExpansion params token)) $
            if typ == SingleBracket
            then warn (getId token) 2198 "Arrays don't work as operands in [ ]. Use a loop (or concatenate with * instead of @)."
            else err (getId token) 2199 "Arrays implicitly concatenate in [[ ]]. Use a loop (or explicit * instead of @)."

    checkBraces typ token =
        when (any isBraceExpansion $ getWordParts token) $
            if typ == SingleBracket
            then warn (getId token) 2200 "Brace expansions don't work as operands in [ ]. Use a loop."
            else err (getId token) 2201 "Brace expansion doesn't happen in [[ ]]. Use a loop."

    checkGlobs typ token =
        when (isGlob token && not (typ == DoubleBracket && isZshGlobQualified params token)) $
            if typ == SingleBracket
            then warn (getId token) 2202 "Globs don't work as operands in [ ]. Use a loop."
            else err (getId token) 2203 "Globs are ignored in [[ ]] except right of =/!=. Use a loop."

    checkNumericalGlob SingleBracket token =
        -- var[x] and x*2 look like globs
        when (shellType params /= Ksh && isGlob token) $
            err (getId token) 2255 "[ ] does not apply arithmetic evaluation. Evaluate with $((..)) for numbers, or use string comparator for strings."


prop_checkReadWithoutR1 = verify checkReadWithoutR "read -a foo"
prop_checkReadWithoutRZsh1 = verifyNot checkReadWithoutR "#!/bin/zsh\nread -k 1 key"
prop_checkReadWithoutRZsh2 = verifyNot checkReadWithoutR "#!/bin/zsh\nread -q yn"
prop_checkReadWithoutRZsh3 = verify checkReadWithoutR "#!/bin/zsh\nread line"
prop_checkReadWithoutRZsh4 = verifyNot checkReadWithoutR "#!/bin/zsh\n_f() { read -Ac words; read -cn cword; read -l line; }"
prop_checkReadWithoutRZsh5 = verify checkReadWithoutR "#!/bin/zsh\nread -z line"
prop_checkReadWithoutRZshDelimiter = verifyCodes checkReadWithoutR [2162, 2162]
    "#!/bin/zsh\nread -d -c payload\nread -d -r payload"
prop_checkReadWithoutRZshEcho = verifyCodes checkReadWithoutR [2162, 2162]
    "#!/bin/zsh\nread -E -u 0 payload\nread -e -u 0"
prop_checkReadWithoutRZshBuiltin = verifyCodes checkReadWithoutR [2162]
    "#!/bin/zsh\nbuiltin read -r line\nbuiltin read -k 1 key\nbuiltin read -qs \"choice?Sure? \"\nbuiltin read line"
prop_checkReadWithoutRZshOperand = verifyCodes checkReadWithoutR [2162]
    "#!/bin/zsh\nread -t $timeout -k 1 key\nread -t $timeout -r line\nread -u $fd -r line\nread -t $timeout line"
prop_checkReadWithoutRZshOldCluster = verifyNot checkReadWithoutR "#!/bin/zsh\nwhile read -u0ek 4096; do :; done"
prop_checkReadWithoutRZshTimeoutZero = verifyCodes checkReadWithoutR [2162, 2162]
    "#!/bin/zsh\nread -t 0 line\nwhile read -t0; do :; done\nread -rt 0 line"
prop_checkReadWithoutRZshDroppedLetters = verifyCodes checkReadWithoutR [2162, 2162]
    "#!/bin/zsh\nread -tr 5 line\nread -u 0 -tk 5 line\nread -tr line\nread -rt 5 line\nread -u 0 -kr 5 key"
prop_checkReadWithoutRZshOperandThenDelimiter = verifyCodes checkReadWithoutR [2162]
    "#!/bin/zsh\nread -t $timeout -d -r line\nread -t $timeout -d : -r line"
prop_checkReadWithoutRZshExpandedOptionDelimiter = verifyCodes checkReadWithoutR [2162, 2162, 2162]
    "#!/bin/zsh\nmode=-E\nread \"$mode\" -d -r line\nmode=-d\nread -t \"$mode\" -r line\nmode=-d\nread -t $mode -r line\nmode=-E\nread \"$mode\" -r line"
prop_checkReadWithoutRZshUnknownOptionDelimiter = verifyCodes checkReadWithoutR [2162]
    "#!/bin/zsh\nread \"$mode\" -d -r line"
prop_checkReadWithoutR2 = verifyNot checkReadWithoutR "read -ar foo"
prop_checkReadWithoutR3 = verifyNot checkReadWithoutR "read -t 0"
prop_checkReadWithoutR4 = verifyNot checkReadWithoutR "read -t 0 && read --d '' -r bar"
prop_checkReadWithoutR5 = verifyNot checkReadWithoutR "read -t 0 foo < file.txt"
prop_checkReadWithoutR6 = verifyNot checkReadWithoutR "read -u 3 -t 0"
checkReadWithoutR params t@(T_SimpleCommand _ _ commandWords) | t `isUnqualifiedCommand` "read"
    && not ("r" `elem` flags || has_t0 || readsZshRaw) =
        info (getId $ getCommandTokenOrThis t) 2162 "read without -r will mangle backslashes."
  where
    isZsh = shellType params == Zsh
    flags = if isZsh then map (:[]) zshOptions else map snd (getAllFlags t)
    -- Start after the effective read and count only options the parser
    -- reaches. A quoted name can stand for a recent literal assignment.
    readArguments = drop 1 $ dropWhile ((/= getId (getCommandTokenOrThis t)) . getId) commandWords
    zshOptions = fst $ zshReadOptionsWith readLiteral readArguments
    prior = zshPriorLiteralValues params t
    readLiteral arg = getLiteralString arg `mplus` expandedLiteral arg
    expandedLiteral (T_NormalWord _ [T_DoubleQuoted _ [T_DollarBraced _ _ body]]) =
        parameterValue body
    expandedLiteral (T_NormalWord _ [T_DollarBraced _ _ body])
        | isNativeZsh params && not (zshMayChangeExpansionAt params t) = do
            value <- parameterValue body
            guard $ not (null value)
            return value
    expandedLiteral _ = Nothing
    parameterValue body = do
        name <- getLiteralString body
        guard $ isVariableName name
        Map.lookup name prior
    -- Completion modes and single-key input do not use -r to read a line.
    readsZshRaw = isZsh && any (`elem` "kqcl") zshOptions
    -- zsh's read -t 0 reads a line that is waiting.
    has_t0 = not isZsh && Just "0" == do
        parsed <- getGnuOpts flagsForRead $ arguments t
        (_, t) <- lookup "t" parsed
        getLiteralString t

checkReadWithoutR _ _ = return ()

prop_checkCpLegacyR1 = verify checkCpLegacyR "cp -r foo bar"
prop_checkCpLegacyR2 = verifyNot checkCpLegacyR "cp -R foo bar"
checkCpLegacyR params t@T_SimpleCommand {} | t `isUnqualifiedCommand` "cp" = case legacyFlag of
  Just (t, _) -> warnWithFix (getId t) 2336 "cp -r behavior is implementation-defined"
                     (fixWith [replaceToken (getId t) params "-R"])
  Nothing -> return ()
  where
    flags = getAllFlags t
    legacyFlag = find ((=="r") . snd) flags
checkCpLegacyR _ _ = return ()

prop_checkUncheckedCd1 = verifyTree checkUncheckedCdPushdPopd "cd ~/src; rm -r foo"
prop_checkUncheckedCd2 = verifyNotTree checkUncheckedCdPushdPopd "cd ~/src || exit; rm -r foo"
prop_checkUncheckedCd3 = verifyNotTree checkUncheckedCdPushdPopd "set -e; cd ~/src; rm -r foo"
prop_checkUncheckedCd4 = verifyNotTree checkUncheckedCdPushdPopd "if cd foo; then rm foo; fi"
prop_checkUncheckedCd5 = verifyTree checkUncheckedCdPushdPopd "if true; then cd foo; fi"
prop_checkUncheckedCd6 = verifyNotTree checkUncheckedCdPushdPopd "cd .."
prop_checkUncheckedCd7 = verifyNotTree checkUncheckedCdPushdPopd "#!/bin/bash -e\ncd foo\nrm bar"
prop_checkUncheckedCd8 = verifyNotTree checkUncheckedCdPushdPopd "set -o errexit; cd foo; rm bar"
prop_checkUncheckedCd9 = verifyTree checkUncheckedCdPushdPopd "builtin cd ~/src; rm -r foo"
prop_checkUncheckedPushd1 = verifyTree checkUncheckedCdPushdPopd "pushd ~/src; rm -r foo"
prop_checkUncheckedPushd2 = verifyNotTree checkUncheckedCdPushdPopd "pushd ~/src || exit; rm -r foo"
prop_checkUncheckedPushd3 = verifyNotTree checkUncheckedCdPushdPopd "set -e; pushd ~/src; rm -r foo"
prop_checkUncheckedPushd4 = verifyNotTree checkUncheckedCdPushdPopd "if pushd foo; then rm foo; fi"
prop_checkUncheckedPushd5 = verifyTree checkUncheckedCdPushdPopd "if true; then pushd foo; fi"
prop_checkUncheckedPushd6 = verifyNotTree checkUncheckedCdPushdPopd "pushd .."
prop_checkUncheckedPushd7 = verifyNotTree checkUncheckedCdPushdPopd "#!/bin/bash -e\npushd foo\nrm bar"
prop_checkUncheckedPushd8 = verifyNotTree checkUncheckedCdPushdPopd "set -o errexit; pushd foo; rm bar"
prop_checkUncheckedPushd9 = verifyNotTree checkUncheckedCdPushdPopd "pushd -n foo"
prop_checkUncheckedPopd1 = verifyTree checkUncheckedCdPushdPopd "popd; rm -r foo"
prop_checkUncheckedPopd2 = verifyNotTree checkUncheckedCdPushdPopd "popd || exit; rm -r foo"
prop_checkUncheckedPopd3 = verifyNotTree checkUncheckedCdPushdPopd "set -e; popd; rm -r foo"
prop_checkUncheckedPopd4 = verifyNotTree checkUncheckedCdPushdPopd "if popd; then rm foo; fi"
prop_checkUncheckedPopd5 = verifyTree checkUncheckedCdPushdPopd "if true; then popd; fi"
prop_checkUncheckedPopd6 = verifyTree checkUncheckedCdPushdPopd "popd"
prop_checkUncheckedPopd7 = verifyNotTree checkUncheckedCdPushdPopd "#!/bin/bash -e\npopd\nrm bar"
prop_checkUncheckedPopd8 = verifyNotTree checkUncheckedCdPushdPopd "set -o errexit; popd; rm bar"
prop_checkUncheckedPopd9 = verifyNotTree checkUncheckedCdPushdPopd "popd -n foo"
prop_checkUncheckedPopd10 = verifyNotTree checkUncheckedCdPushdPopd "cd ../.."
prop_checkUncheckedPopd11 = verifyNotTree checkUncheckedCdPushdPopd "cd ../.././.."
prop_checkUncheckedPopd12 = verifyNotTree checkUncheckedCdPushdPopd "cd /"
prop_checkUncheckedPopd13 = verifyTree checkUncheckedCdPushdPopd "cd ../../.../.."
prop_checkUncheckedCdInFunction1 = verifyNotTree checkUncheckedCdPushdPopd "#!/bin/bash\nfoo() {\n  cd /abc\n}"
prop_checkUncheckedCdInFunction2 = verifyNotTree checkUncheckedCdPushdPopd "foo() { cd /abc; return; }"
prop_checkUncheckedCdInFunction3 = verifyNotTree checkUncheckedCdPushdPopd "foo() { cd /abc; exit; }"
prop_checkUncheckedCdInFunction4 = verifyTree checkUncheckedCdPushdPopd "foo() { cd /abc; return 0; }"
prop_checkUncheckedCdInFunction5 = verifyTree checkUncheckedCdPushdPopd "foo() { cd /abc; return > output; }"
prop_checkUncheckedCdInFunction6 = verifyTree checkUncheckedCdPushdPopd "foo() { cd /abc; return | cat; }"
prop_checkUncheckedCdInFunction7 = verifyNotTree checkUncheckedCdPushdPopd "foo() { cd /abc; return $?; }"
prop_checkUncheckedCdInFunction8 = verifyNotTree checkUncheckedCdPushdPopd "foo() { cd /abc; exit $?; }"
-- An anonymous function's status isn't checked by a caller, unlike a function's
prop_checkUncheckedCdInFunctionZsh = verifyTree checkUncheckedCdPushdPopd "#!/bin/zsh\n() { cd /abc }"
prop_checkUncheckedCdInFunctionZsh2 = verifyNotTree checkUncheckedCdPushdPopd "#!/bin/zsh\nf() cd \"$1\"\nf /tmp || exit"
prop_checkUncheckedCdInFunctionZsh3 = verifyNotTree checkUncheckedCdPushdPopd "#!/bin/zsh\n() { cd /abc } || exit"
prop_checkUncheckedCdZshLocalErrexit1 = verifyNotTree checkUncheckedCdPushdPopd "#!/bin/zsh\nf() { setopt localoptions errexit; cd /tmp; foo; }"
prop_checkUncheckedCdZshLocalErrexit2 = verifyTree checkUncheckedCdPushdPopd "#!/bin/zsh\nf() { setopt localoptions errexit; }\ncd /tmp\nfoo"
prop_checkUncheckedCdZshLocalErrexit3 = verifyNotTree checkUncheckedCdPushdPopd "#!/bin/zsh\nf() { setopt localoptions errexit; g; }\ng() { cd /tmp; foo; }"
-- zsh: a cd right before a return or exit that passes its status on, as in
-- a function's body, also in an if or a loop
prop_checkUncheckedCdZshBeforeReturn1 = verifyNotTree checkUncheckedCdPushdPopd "#!/bin/zsh\nf() {\n  if ! git pull; then\n    warn\n    cd \"$old\"\n    return\n  fi\n  work\n}"
prop_checkUncheckedCdZshBeforeReturn2 = verifyNotTree checkUncheckedCdPushdPopd "#!/bin/zsh\nfor d in a b; do cd $d; exit $?; done"
prop_checkUncheckedCdZshBeforeReturn3 = verifyTree checkUncheckedCdPushdPopd "#!/bin/zsh\nf() { if x; then cd \"$old\"; return 1; fi; work; }"
prop_checkUncheckedCdZshBeforeReturn4 = verifyTree checkUncheckedCdPushdPopd "#!/bin/zsh\nf() { if x; then cd \"$old\"; fi; work; }"
prop_checkUncheckedCdBashBeforeReturn = verifyTree checkUncheckedCdPushdPopd "f() { if x; then cd \"$old\"; return; fi; work; }"
prop_checkUncheckedCdZshBeforeReturnMaskedPipe = verifyTree checkUncheckedCdPushdPopd "#!/bin/zsh\nf() { if x; then cd \"$old\" | cat; return; fi; work; }"
prop_checkUncheckedCdZshBeforeReturnMaskedAsync = verifyTree checkUncheckedCdPushdPopd "#!/bin/zsh\nf() { if x; then cd \"$old\" &\nreturn; fi; work; }"
prop_checkUncheckedCdZshBeforeReturnAndIf = verifyNotTree checkUncheckedCdPushdPopd "#!/bin/zsh\nf() { if x; then [[ -d $d ]] && builtin pushd -q \"$d\" &>/dev/null; return $?; fi; work; }"
prop_checkUncheckedCdZshBeforeReturnOrIf = verifyNotTree checkUncheckedCdPushdPopd "#!/bin/zsh\nf() { if x; then use_old || cd \"$old\"; return; fi; work; }"
prop_checkUncheckedCdZshBeforeReturnAndIfPipe = verifyTree checkUncheckedCdPushdPopd "#!/bin/zsh\nf() { if x; then ready && cd \"$old\" | cat; return; fi; work; }"
prop_checkUncheckedCdZshLaterBuiltinErrexit = verifyTree checkUncheckedCdPushdPopd "#!/bin/zsh\nf() { setopt localoptions; cd /missing; work; builtin set -e; }\nf"
prop_checkUncheckedCdZshEarlierBuiltinErrexit = verifyNotTree checkUncheckedCdPushdPopd "#!/bin/zsh\nf() { setopt localoptions; builtin set -e; cd /missing; work; }\nf"
-- zsh: err_return stops a function or script at a failing cd, as errexit does
prop_checkUncheckedCdZshErrReturn1 = verifyNotTree checkUncheckedCdPushdPopd "#!/bin/zsh\nemulate -L zsh\nsetopt err_return\nf() { cd /tmp; foo; }\ncd /tmp\nfoo"
prop_checkUncheckedCdZshErrReturn2 = verifyNotTree checkUncheckedCdPushdPopd "#!/bin/zsh\nf() { setopt localoptions errreturn; cd /tmp; foo; }"
prop_checkUncheckedCdZshErrReturn3 = verifyTree checkUncheckedCdPushdPopd "#!/bin/zsh\nf() { setopt localoptions errreturn; }\ncd /tmp\nfoo"
prop_checkUncheckedCdZshErrReturn4 = verifyTree checkUncheckedCdPushdPopd "#!/bin/zsh\nsetopt err_return\nunsetopt err_return\ncd /tmp\nfoo"
prop_checkUncheckedCdBashErrReturn = verifyTree checkUncheckedCdPushdPopd "#!/bin/bash\nshopt -s err_return\ncd /tmp\nfoo"
prop_checkUncheckedCdZshErrReturn5 = verifyNotTree checkUncheckedCdPushdPopd "#!/bin/zsh\nemulate -LR zsh -o extended_glob -o err_return\nfor d in a b; do cd $d; make; done"
prop_checkUncheckedCdZshErrReturn6 = verifyNotTree checkUncheckedCdPushdPopd "#!/bin/zsh\nsetopt err_return\n{\n  builtin cd \"$dir\"\n  git init -q\n} always {\n  cd /\n}"
prop_checkUncheckedCdZshErrReturn7 = verifyNotTree checkUncheckedCdPushdPopd "#!/bin/zsh\nbuiltin set -o err_return\nprobe() { cd /tmp; foo; }\nprobe"
-- Codex's review: cases where zsh goes on after the failing cd
prop_checkUncheckedCdZshErrReturnLater = verifyTree checkUncheckedCdPushdPopd "#!/bin/zsh\ncd /tmp\nfoo\nsetopt err_return"
prop_checkUncheckedCdZshErrReturnElsewhere = verifyTree checkUncheckedCdPushdPopd "#!/bin/zsh\nf() { { : } always { builtin popd -q; }; foo; }\nf\ng() { setopt err_return; }"
prop_checkUncheckedCdZshErrReturnSubshell = verifyTree checkUncheckedCdPushdPopd "#!/bin/zsh\n( setopt err_return )\ncd /tmp\nfoo"
prop_checkUncheckedCdZshErrReturnCaller = verifyTree checkUncheckedCdPushdPopd "#!/bin/zsh\nworker() { cd /tmp; foo; }\nguarded() { setopt localoptions err_return; worker; }\nworker\nguarded"
prop_checkUncheckedCdZshErrReturnInFunction = verifyTree checkUncheckedCdPushdPopd "#!/bin/zsh\nsetopt localoptions\nconfigure() { setopt err_return; }\nconfigure\ncd /tmp\nfoo"
prop_checkUncheckedCdZshErrReturnEmulate = verifyTree checkUncheckedCdPushdPopd "#!/bin/zsh\nsetopt err_return\nprobe() { emulate -L zsh; cd /tmp; foo; }\nprobe"
prop_checkUncheckedCdZshErrReturnCondition = verifyTree checkUncheckedCdPushdPopd "#!/bin/zsh\nsetopt err_return\nif builtin cd /tmp; print x; then foo; fi"
prop_checkUncheckedCdZshErrReturnBang = verifyTree checkUncheckedCdPushdPopd "#!/bin/zsh\nsetopt err_return\n! builtin cd /tmp\nfoo"
prop_checkUncheckedCdZshErrReturnPipe = verifyTree checkUncheckedCdPushdPopd "#!/bin/zsh\nsetopt err_return\nbuiltin cd /tmp | :\nfoo"
prop_checkUncheckedCdZshErrReturnAndIf = verifyTree checkUncheckedCdPushdPopd "#!/bin/zsh\nsetopt err_return\nready && cd /tmp\nfoo"
prop_checkUncheckedCdZshErrReturnOffInIf = verifyTree checkUncheckedCdPushdPopd "#!/bin/zsh\nsetopt err_return\nif :; then setopt no_err_return; fi\ncd /tmp\nfoo"
prop_checkUncheckedCdZshErrReturnOptionsArray = verifyTree checkUncheckedCdPushdPopd "#!/bin/zsh\nsetopt err_return\noptions[errreturn]=off\ncd /tmp\nfoo"
-- Codex's second review
prop_checkUncheckedCdZshErrReturnDefinedInFunction = verifyTree checkUncheckedCdPushdPopd "#!/bin/zsh\ndefine() {\n  setopt localoptions err_return\n  worker() { builtin cd /tmp; foo; }\n}\ndefine\nworker"
prop_checkUncheckedCdZshErrReturnResetBeforeCall = verifyTree checkUncheckedCdPushdPopd "#!/bin/zsh\nsetopt err_return\nworker() { builtin cd /tmp; foo; }\nif :; then emulate -R zsh; fi\nworker"
prop_checkUncheckedCdZshErrReturnResetInCase = verifyTree checkUncheckedCdPushdPopd "#!/bin/zsh\nsetopt err_return\ncase yes in yes) emulate -R zsh ;; esac\nbuiltin cd /tmp\nfoo"
prop_checkUncheckedCdZshErrReturnResetInAlways = verifyTree checkUncheckedCdPushdPopd "#!/bin/zsh\nsetopt err_return\n{ : } always { emulate -R zsh; }\nbuiltin cd /tmp\nfoo"
prop_checkUncheckedCdZshErrReturnEval = verifyTree checkUncheckedCdPushdPopd "#!/bin/zsh\nsetopt err_return\neval 'unsetopt err_return'\nbuiltin cd /tmp\nfoo"
prop_checkUncheckedCdZshErrReturnBackground = verifyTree checkUncheckedCdPushdPopd "#!/bin/zsh\nsetopt err_return\nbuiltin cd /tmp &\nfoo"
prop_checkUncheckedCdZshErrReturnSubstitution = verifyTree checkUncheckedCdPushdPopd "#!/bin/zsh\nsetopt err_return\nprint -r -- \"$(builtin cd /tmp; pwd)\"\nfoo"
prop_checkUncheckedCdZshErrReturnShadowed = verifyTree checkUncheckedCdPushdPopd "#!/bin/zsh\nsetopt() { :; }\nsetopt err_return\nbuiltin cd /tmp\nfoo"
prop_checkUncheckedCdZshErrReturnPatternOff = verifyTree checkUncheckedCdPushdPopd "#!/bin/zsh\nsetopt err_return\nunsetopt -m 'errretur[n]'\nbuiltin cd /tmp\nfoo"
prop_checkUncheckedCdZshErrReturnLocalAnonymous = verifyNotTree checkUncheckedCdPushdPopd "#!/bin/zsh\nsetopt err_return\nf() {\n  () { emulate -L zsh; work; } || return 1\n  builtin cd /tmp\n  foo\n}\nf"
prop_checkUncheckedCdZshErrReturnAnonymous = verifyNotTree checkUncheckedCdPushdPopd "#!/bin/zsh\nsetopt err_return\n() {\n  builtin cd /tmp\n  foo\n}"
-- Codex's third review
prop_checkUncheckedCdZshErrReturnAnonymousDefinition = verifyTree checkUncheckedCdPushdPopd "#!/bin/zsh\n() {\n  setopt local_options err_return\n  worker() { builtin cd /tmp; foo; }\n}\nworker"
prop_checkUncheckedCdZshErrReturnCallerEmulate = verifyTree checkUncheckedCdPushdPopd "#!/bin/zsh\nsetopt err_return\nworker() { builtin cd /tmp; foo; }\nrun() { emulate -L zsh; worker; }\nrun"
prop_checkUncheckedCdZshErrReturnIfCondition = verifyTree checkUncheckedCdPushdPopd "#!/bin/zsh\nsetopt err_return\nif emulate -R zsh; then builtin cd /tmp; foo; fi"
prop_checkUncheckedCdZshErrReturnCaseArm = verifyTree checkUncheckedCdPushdPopd "#!/bin/zsh\nsetopt err_return\ncase yes in yes) emulate -R zsh; builtin cd /tmp; foo;; esac"
prop_checkUncheckedCdZshErrReturnLoopTurn = verifyTree checkUncheckedCdPushdPopd "#!/bin/zsh\nsetopt err_return\nfor turn in 1 2; do if [[ $turn == 2 ]]; then builtin cd /tmp; foo; fi; emulate -R zsh; done"
prop_checkUncheckedCdZshErrReturnAlias = verifyTree checkUncheckedCdPushdPopd "#!/bin/zsh\nalias setopt=':'\nsetopt err_return\nbuiltin cd /tmp\nfoo"
prop_checkUncheckedCdZshErrReturnDynamic = verifyTree checkUncheckedCdPushdPopd "#!/bin/zsh\nsetopt err_return\nmode=zsh\nemulate -R \"$mode\"\nbuiltin cd /tmp\nfoo"
prop_checkUncheckedCdZshErrReturnDynamicOption = verifyTree checkUncheckedCdPushdPopd "#!/bin/zsh\nsetopt err_return\nsetopt \"$option\"\nbuiltin cd /tmp\nfoo"
prop_checkUncheckedCdZshErrReturnCoproc = verifyTree checkUncheckedCdPushdPopd "#!/bin/zsh\nsetopt err_return\ncoproc builtin cd /tmp\nfoo"
prop_checkUncheckedCdZshErrReturnSetArgs = verifyNotTree checkUncheckedCdPushdPopd "#!/bin/zsh\nsetopt err_return\nset -- \"$@\" x\nbuiltin cd /tmp\nfoo"
prop_checkUncheckedCdZshErrReturnBeforeEnabler = verifyNotTree checkUncheckedCdPushdPopd "#!/bin/zsh\nemulate -L zsh\nsetopt err_return\nf() { builtin cd /tmp; foo; }\nf"

checkUncheckedCdPushdPopd params root =
    if shellType params /= Zsh && hasErrexit params then
        []
    else execWriter $ doAnalysis checkElement root
  where
    checkElement t@T_SimpleCommand {}
        | name `elem` ["cd", "pushd", "popd"]
            && not (isSafeDir t)
            && not (name `elem` ["pushd", "popd"] && ("n" `elem` map snd (getAllFlags t)))
            && not (isLastCommandInFunction t)
            && not (isCondition $ getPath (parentMap params) t)
            && not (zshCanSuppressOption params "errexit" (hasErrexitAt params t) t)
            && not (zshErrReturnStops t)
            && not (isBeforeZshReturn t) =
                warnWithFix (getId t) 2164
                    ("Use '" ++ name ++ " ... || exit' or '" ++ name ++ " ... || return' in case " ++ name ++ " fails.")
                    (fixWith [replaceEnd (getId t) params 0 " || exit"])
        where name = getName t
    checkElement _ = return ()
    getName t = fromMaybe "" $ getCommandName t
    -- zsh: err_return is on at the cd, so a failing cd returns from the
    -- function or ends the script. This is kept simple and strict:
    -- * An earlier command in the blocks around the cd turns it on, as
    --   setopt err_return or emulate -L zsh -o err_return does. From a named
    --   function this may also be a command of the script's top level before
    --   the definition, when the function is defined at the top level.
    -- * Nothing in the script may turn it off: no emulate, eval, unsetopt,
    --   setopt-like command with an argument it can't read, unsetopt -m,
    --   $options assignment, alias or function named like one of these. Allowed
    --   are the commands before the one that turns it on in its own list, and
    --   those in a function that keeps its options local and calls none of
    --   the script's functions.
    -- * The cd's status is not tested and reaches the shell: not in a
    --   condition, after !, in && or ||, in a pipeline of several commands, in
    --   the background, a coprocess or a substitution.
    zshErrReturnStops t =
        shellType params == Zsh && not errReturnMayBeOffAnywhere && not (testedStatus path)
            && case enabler of
                Just (_, allowed) -> not (any (killsAfter allowed) errReturnKillers)
                Nothing -> False
      where
        path = NE.toList $ getPath (parentMap params) t
        pairs = zip path (drop 1 path)
        (inside, outside) = break (isNamedFunction . snd) pairs
        -- The earlier commands that run before the cd, nearest first, as the
        -- rest of their own list after each one
        chains = [earlierIn child parent | (child, parent) <- inside]
            ++ case outside of
                _:outer -> case break (isScript . snd) outer of
                    (wrappers, (child, script):_) | all (isWrapper . snd) wrappers -> [earlierIn child script]
                    _ -> []
                _ -> []
        enabler = listToMaybe [(command, older) | chain <- chains, (command, older) <- zip chain (drop 1 (tailsOf chain)), turnsOn command]
        tailsOf l = l : case l of [] -> []; _:rest -> tailsOf rest
        killsAfter allowed killer =
            let ids = map getId (NE.toList $ getPath (parentMap params) killer)
            in not (any ((`elem` ids) . getId) allowed) && not (inQuietFunction (filter (`notElem` map getId path) ids))
    isNamedFunction t = case t of T_Function {} -> True; _ -> False
    isScript t = case t of T_Script {} -> True; _ -> False
    isWrapper t = case t of
        T_Annotation {} -> True
        T_Redirecting {} -> True
        T_Pipeline _ [] [_] -> True
        _ -> False
    earlierIn child parent =
        case find (any (sameToken child)) (getCommandSequences parent) of
            Just commands -> reverse (takeWhile (not . sameToken child) commands)
            Nothing -> []
    sameToken a b = getId a == getId b
    errReturnState change =
        case change of
            ZshSetOption "errreturn" -> Just True
            ZshUnsetOption "errreturn" -> Just False
            ZshEmulate _ -> Just False
            _ -> Nothing
    netErrReturn simple = listToMaybe $ mapMaybe errReturnState $ reverse (zshCommandOptionChanges simple)
    turnsOn command = maybe False ((== Just True) . netErrReturn) (zshDirectSimpleCommand command)
    optionCommands = ["setopt", "unsetopt", "set", "emulate"]
    -- The name of a command after builtin or command, and its arguments
    commandWords simple =
        case simple of
            T_SimpleCommand _ _ (w:rest) | getLiteralString w `elem` [Just "builtin", Just "command"] -> named rest
            T_SimpleCommand _ _ words -> named words
            _ -> Nothing
      where
        named (w:rest) = (\name -> (name, rest)) <$> getLiteralString w
        named [] = Nothing
    -- The simple commands that may turn err_return off, or whose effect on it
    -- is unknown
    errReturnKillers = execWriter $ doAnalysis killer root
    killer t =
        case commandWords t of
            Just ("eval", _) -> tell [t]
            Just (name, args) | name `elem` optionCommands ->
                when (netErrReturn t /= Just True && (netErrReturn t == Just False || unreadable name args)) $ tell [t]
            _ -> return ()
    unreadable name args =
        case name of
            "set" -> any (isNothing . getLiteralString) (take 1 args)
                || or [isNothing (getLiteralString next) | (flag, next) <- zip args (drop 1 args),
                                                         maybe False (\f -> "-" `isPrefixOf` f || "+" `isPrefixOf` f) (getLiteralString flag),
                                                         maybe False ('o' `elem`) (getLiteralString flag)]
            "unsetopt" -> any (isNothing . getLiteralString) args || any (maybe False (\w -> "-" `isPrefixOf` w && 'm' `elem` w) . getLiteralString) args
            _ -> any (isNothing . getLiteralString) args
    scriptFunctions = execWriter $ doAnalysis (\t -> case t of T_Function _ _ _ name _ -> tell [name]; _ -> return ()) root
    cdCommandBuiltins = zshMayRunCommandBuiltin root
    -- A function that keeps its options local and calls none of the script's
    -- functions can't turn err_return off for the cd
    inQuietFunction ids = any quiet [t | id <- ids, Just t <- [Map.lookup id (idMap params)]]
      where
        quiet t =
            case t of
                T_Function _ _ _ _ body -> quietBody body
                T_AnonymousFunction _ _ body -> quietBody body
                _ -> False
        quietBody body = zshKeepsOptionsLocal cdCommandBuiltins body
            && not (any (`elem` scriptFunctions) [name | T_SimpleCommand _ _ (w:_) <- universe body, Just name <- [getLiteralString w]])
        universe t = execWriter $ doAnalysis (\x -> tell [x]) t
    errReturnMayBeOffAnywhere = not (null $ execWriter $ doAnalysis offAnywhere root)
    offAnywhere t =
        case t of
            T_Assignment _ _ "options" _ _ -> tell [()]
            T_Function _ _ _ name _ | name `elem` ("eval" : "builtin" : "command" : optionCommands) -> tell [()]
            T_SimpleCommand {} | fmap fst (commandWords t) == Just "alias" -> tell [()]
            _ -> return ()
    testedStatus path = any tested $ takeWhile (not . isFunctionOrAnonymous . snd) (zip path (drop 1 path))
    tested (child, parent) =
        case parent of
            T_Banged {} -> True
            T_AndIf {} -> True
            T_OrIf {} -> True
            T_Pipeline _ _ (_:_:_) -> True
            T_Backgrounded {} -> True
            T_CoProc {} -> True
            T_CoProcBody {} -> True
            T_DollarExpansion {} -> True
            T_Backticked {} -> True
            T_ProcSub {} -> True
            T_IfExpression _ branches _ -> any (any (sameToken child) . fst) branches
            T_WhileExpression _ condition _ -> any (sameToken child) condition
            T_UntilExpression _ condition _ -> any (sameToken child) condition
            _ -> False
    isLastCommandInFunction t =
        go $ NE.tail $ getPath (parentMap params) t
      where
        go (child:T_BraceGroup _ commands:T_Function {}:_) =
            case dropWhile ((/= getId child) . getId) commands of
                [_] -> True
                [_, next] -> returnsStatus next
                _ -> False
        -- zsh: `f() cd "$1"`, where the command is the whole body
        go (child:T_Function _ _ _ _ body:_) | getId body == getId child && isCommandBody body = True
        go (_:rest) = go rest
        go [] = False
        isCommandBody t =
            case t of
                T_BraceGroup {} -> False
                T_Subshell {} -> False
                _ -> True
    -- `return`, `exit`, `return $?` or `exit $?`
    returnsStatus t =
        case t of
            T_Pipeline _ [] [T_Redirecting _ [] (T_SimpleCommand _ [] (cmd:args))] ->
                getLiteralString cmd `elem` [Just "return", Just "exit"] && case args of
                    [] -> True
                    [T_NormalWord _ [T_DollarBraced _ False status]] -> getLiteralString status == Just "?"
                    _ -> False
            _ -> False
    -- zsh: nothing runs in the wrong directory after the cd, and its status
    -- is passed on, in any list of commands, as in `then cd "$old"; return; fi`
    isBeforeZshReturn t =
        shellType params == Zsh && go (NE.tail $ getPath (parentMap params) t)
      where
        go (child:parent:rest) =
            case filter (any ((== getId child) . getId)) (getCommandSequences parent) of
                list:_ -> case dropWhile ((/= getId child) . getId) list of
                    [_, next] -> returnsStatus next
                    _ -> False
                [] | isStatusWrapper child parent -> go (parent:rest)
                [] -> False
        go _ = False
        -- Where the status of the cd is the status of the whole: alone in a
        -- pipeline, with redirections, or last in an && or || list, as in
        -- `[[ -d $d ]] && cd "$d"; return $?`
        isStatusWrapper child parent =
            case parent of
                T_Pipeline _ [] [command] -> getId child == getId command
                T_Redirecting _ _ command -> getId child == getId command
                T_Annotation _ _ command -> getId child == getId command
                T_AndIf _ _ right -> getId child == getId right
                T_OrIf _ _ right -> getId child == getId right
                _ -> False
    isSafeDir t = case oversimplify t of
          [_, str] -> str `matches` regex
          _ -> False
    regex = mkRegex "^/*((\\.|\\.\\.)/+)*(\\.|\\.\\.)?$"

prop_checkLoopVariableReassignment1 = verify checkLoopVariableReassignment "for i in *; do for i in *.bar; do true; done; done"
prop_checkLoopVariableReassignment2 = verify checkLoopVariableReassignment "for i in *; do for((i=0; i<3; i++)); do true; done; done"
prop_checkLoopVariableReassignment3 = verifyNot checkLoopVariableReassignment "for i in *; do for j in *.bar; do true; done; done"
prop_checkLoopVariableReassignment4 = verifyNot checkLoopVariableReassignment "for _ in *; do for _ in *.bar; do true; done; done"
checkLoopVariableReassignment params token =
    sequence_ $ case token of
        T_ForIn {} -> check
        T_ForArithmetic {} -> check
        _ -> Nothing
  where
    check = do
        str <- loopVariable token
        guard $ str /= "_"
        next <- find (\x -> loopVariable x == Just str) path
        return $ do
            warn (getId token) 2165 "This nested loop overrides the index variable of its parent."
            warn (getId next)  2167 "This parent loop has its index variable overridden."
    path = NE.tail $ getPath (parentMap params) token
    loopVariable :: Token -> Maybe String
    loopVariable t =
        case t of
            T_ForIn _ (s:_) _ _ -> return s
            T_ForArithmetic _
                (TA_Sequence _
                    [TA_Assignment _ "="
                        (TA_Variable _ var _ ) _])
                            _ _ _ -> return var
            _ -> fail "not loop"

prop_checkTrailingBracket1 = verify checkTrailingBracket "if -z n ]]; then true; fi "
prop_checkTrailingBracket2 = verifyNot checkTrailingBracket "if [[ -z n ]]; then true; fi "
prop_checkTrailingBracket3 = verify checkTrailingBracket "a || b ] && thing"
prop_checkTrailingBracket4 = verifyNot checkTrailingBracket "run [ foo ]"
prop_checkTrailingBracket5 = verifyNot checkTrailingBracket "run bar ']'"
checkTrailingBracket _ token =
    case token of
        T_SimpleCommand _ _ tokens@(_:_) -> check (last tokens) token
        _ -> return ()
  where
    check (T_NormalWord id [T_Literal _ str]) command
        | str `elem` [ "]]", "]" ]
        && opposite `notElem` parameters
        = warn id 2171 $
            "Found trailing " ++ str ++ " outside test. Add missing " ++ opposite ++ " or quote if intentional."
        where
            opposite = invert str
            parameters = oversimplify command
    check _ _ = return ()
    invert s =
        case s of
            "]]" -> "[["
            "]" -> "["
            x -> x

prop_checkReturnAgainstZero1 = verify checkReturnAgainstZero "[ $? -eq 0 ]"
prop_checkReturnAgainstZero2 = verify checkReturnAgainstZero "[[ \"$?\" -gt 0 ]]"
prop_checkReturnAgainstZero3 = verify checkReturnAgainstZero "[[ 0 -ne $? ]]"
prop_checkReturnAgainstZero4 = verifyNot checkReturnAgainstZero "[[ $? -eq 4 ]]"
prop_checkReturnAgainstZero5 = verify checkReturnAgainstZero "[[ 0 -eq $? ]]"
prop_checkReturnAgainstZero6 = verifyNot checkReturnAgainstZero "[[ $R -eq 0 ]]"
prop_checkReturnAgainstZero7 = verify checkReturnAgainstZero "(( $? == 0 ))"
prop_checkReturnAgainstZero8 = verify checkReturnAgainstZero "(( $? ))"
prop_checkReturnAgainstZero9 = verify checkReturnAgainstZero "(( ! $? ))"
prop_checkReturnAgainstZero10 = verifyNot checkReturnAgainstZero "x=$(( $? > 0 ))"
prop_checkReturnAgainstZero11 = verify checkReturnAgainstZero "(( ! ! ! $? ))"
prop_checkReturnAgainstZero12 = verify checkReturnAgainstZero "[ ! $? -eq 0 ]"
prop_checkReturnAgainstZero13 = verifyNot checkReturnAgainstZero "(( ! $? && $? > 42))"
prop_checkReturnAgainstZero14 = verifyNot checkReturnAgainstZero "[[ -e foo || $? -eq 0 ]]"
prop_checkReturnAgainstZero15 = verifyNot checkReturnAgainstZero "(( $?, n=1 ))"
prop_checkReturnAgainstZero16 = verifyNot checkReturnAgainstZero "(( $? || $? == 4 ))"
prop_checkReturnAgainstZero17 = verifyNot checkReturnAgainstZero "(( $? + 0 ))"
prop_checkReturnAgainstZero18 = verifyNot checkReturnAgainstZero "f() { if [ $? -eq 0 ]; then :; fi; }"
prop_checkReturnAgainstZero19 = verifyNot checkReturnAgainstZero "f() ( [ $? -eq 0 ] || exit 42; )"
prop_checkReturnAgainstZero20 = verify checkReturnAgainstZero "f() { if :; then x; [ $? -eq 0 ] && exit; fi; }"
prop_checkReturnAgainstZero21 = verify checkReturnAgainstZero "(( ( $? ) ))"
prop_checkReturnAgainstZero22 = verify checkReturnAgainstZero "[[ ( $? -eq 0 ) ]]"
prop_checkReturnAgainstZeroZsh1 = verifyNot checkReturnAgainstZero "#!/bin/zsh\n{ foo } always { (( $? )) && rm x }"
prop_checkReturnAgainstZeroZsh2 = verify checkReturnAgainstZero "#!/bin/zsh\n{ foo } always { bar; (( $? )) && rm x }"
checkReturnAgainstZero params token =
    case token of
        TC_Binary id _ op lhs rhs -> check op lhs rhs
        TA_Binary id op lhs rhs
            | op `elem` [">", "<", ">=", "<=", "==", "!="] -> check op lhs rhs
        TA_Unary id op@"!" exp
            | isExitCode exp -> message (checksSuccessLhs op) (getId exp)
        TA_Sequence _ [exp]
            | isExitCode exp -> message False (getId exp)
        _ -> return ()
  where
    -- We don't want to warn about composite expressions like
    -- [[ $? -eq 0 || $? -eq 4 ]] since these can be annoying to rewrite.
    isOnlyTestInCommand t =
        case NE.tail $ getPath (parentMap params) t of
            (T_Condition {}):_ -> True
            (T_Arithmetic {}):_ -> True
            (TA_Sequence _ [_]):(T_Arithmetic {}):_ -> True

            -- Some negations and groupings are also fine
            next@(TC_Unary _ _ "!" _):_ -> isOnlyTestInCommand next
            next@(TA_Unary _ "!" _):_ -> isOnlyTestInCommand next
            next@(TC_Group {}):_ -> isOnlyTestInCommand next
            next@(TA_Sequence _ [_]):_ -> isOnlyTestInCommand next
            next@(TA_Parenthesis _ _):_ -> isOnlyTestInCommand next
            _ -> False

    -- TODO: Do better $? tracking and filter on whether
    -- the target command is in the same function
    getFirstCommandInFunction = f
      where
        f t = case t of
            T_Function _ _ _ _ x -> f x
            T_BraceGroup _ (x:_) -> f x
            T_Subshell _ (x:_) -> f x
            T_Annotation _ _ x -> f x
            T_AndIf _ x _ -> f x
            T_OrIf _ x _ -> f x
            T_Pipeline _ _ (x:_) -> f x
            T_Redirecting _ _ (T_IfExpression _ (((x:_),_):_) _) -> f x
            x -> x

    isFirstCommandInFunction = fromMaybe False $ do
        let path = getPath (parentMap params) token
        func <- find isFunction path
        cmd <- getClosestCommand (parentMap params) token
        return $ getId cmd == getId (getFirstCommandInFunction func)

    -- Is "$? op 0" trying to check if the command succeeded?
    checksSuccessLhs op = not $ op `elem` ["-gt", "-ne", "!=", "!"]
    -- Is "0 op $?" trying to check if the command succeeded?
    checksSuccessRhs op = op `notElem` ["-ne", "!="]

    check op lhs rhs =
        if isZero rhs && isExitCode lhs
        then message (checksSuccessLhs op) (getId lhs)
        else when (isZero lhs && isExitCode rhs) $ message (checksSuccessRhs op) (getId rhs)
    isZero t = getLiteralString t == Just "0"
    isExitCode t =
        case getWordParts t of
            [T_DollarBraced _ _ l] -> concat (oversimplify l) == "?"
            _ -> False

    -- zsh: $? at the start of an always block is the status of the block before it
    isFirstInAlways = fromMaybe False $ do
        cmd <- getClosestCommand (parentMap params) token
        listToMaybe [() | T_TryAlways _ _ block <- NE.toList $ getPath (parentMap params) token,
            getId (getFirstCommandInFunction block) == getId cmd]
        return True

    message forSuccess id = when (isOnlyTestInCommand token && not isFirstCommandInFunction && not isFirstInAlways) $ style id 2181 $
        "Check exit code directly with e.g. 'if " ++ (if forSuccess then "" else "! ") ++ "mycmd;', not indirectly with $?."


prop_checkRedirectedNowhere1 = verify checkRedirectedNowhere "> file"
prop_checkRedirectedNowhereZsh1 = verifyNot checkRedirectedNowhere "#!/bin/zsh\n>! file <<< text"
prop_checkRedirectedNowhereZsh2 = verify checkRedirectedNowhere "#!/bin/zsh\n> file"
prop_checkRedirectedNowhereZsh3 = verify checkRedirectedNowhere "#!/bin/bash\n> file <<< text"
prop_checkRedirectedNowhere2 = verify checkRedirectedNowhere "> file | grep foo"
prop_checkRedirectedNowhereZshCopy = all (verifyNot checkRedirectedNowhere) ["#!/bin/zsh\nf() { >&1; }", "#!/bin/zsh\n>&2"]
prop_checkRedirectedNowhereZshCopyEmulated = all (verify checkRedirectedNowhere) ["#!/bin/sh\n>&1", "#!/bin/zsh\nemulate sh\n>&1", "#!/bin/zsh\n2>&1", "#!/bin/zsh\n>&3"]
prop_checkRedirectedNowhereZshChangedNullCommand = all (verify checkRedirectedNowhere) [
    "#!/bin/zsh\nsetopt SH_NULLCMD\n>&1",
    "#!/bin/zsh\nf() { emulate -L sh; >&1; }; f",
    "#!/bin/zsh\nf() { emulate -L ksh; >&1; }; f",
    "#!/bin/zsh\nf() { local NULLCMD=; >&1; }; f",
    "#!/bin/zsh\nNULLCMD=:\n>&1",
    "#!/bin/zsh\nunset NULLCMD\n>&1"]
prop_checkRedirectedNowhereZsh4 = verifyNot checkRedirectedNowhere "#!/bin/zsh\nx=$(< file | grep foo)"
prop_checkRedirectedNowhereZsh5 = verify checkRedirectedNowhere "#!/bin/zsh\ngrep foo | < bar"
prop_checkRedirectedNowhereZsh6 = verify checkRedirectedNowhere "#!/bin/zsh\n2> file | grep foo"
prop_checkRedirectedNowhereZsh7 = verify checkRedirectedNowhere "#!/bin/bash\nx=$(< file | grep foo)"
prop_checkRedirectedNowhere3 = verify checkRedirectedNowhere "grep foo | > bar"
prop_checkRedirectedNowhere4 = verifyNot checkRedirectedNowhere "grep foo > bar"
prop_checkRedirectedNowhere5 = verifyNot checkRedirectedNowhere "foo | grep bar > baz"
prop_checkRedirectedNowhere6 = verifyNot checkRedirectedNowhere "var=$(value) 2> /dev/null"
prop_checkRedirectedNowhere7 = verifyNot checkRedirectedNowhere "var=$(< file)"
prop_checkRedirectedNowhere8 = verifyNot checkRedirectedNowhere "var=`< file`"
checkRedirectedNowhere params token =
    case token of
        T_Pipeline _ _ [single] -> sequence_ $ do
            redir <- getDanglingRedirect single
            guard . not $ isInExpansion token
            -- zsh runs $NULLCMD for these, as in `>! file <<< text`
            guard . not $ shellType params == Zsh && hasInput single
            -- The default null command for these duplications is cat.
            guard . not $ copiesStdin single && hasZshDefaultNullCommand params
            return $ warn (getId redir) 2188 "This redirection doesn't have a command. Move to its command (or use 'true' as no-op)."

        T_Pipeline _ _ list -> forM_ (zip (True : repeat False) list) $ \(isFirst, x) -> sequence_ $ do
            redir <- getDanglingRedirect x
            -- zsh runs $READNULLCMD for `< file | cmd`
            guard . not $ shellType params == Zsh && isFirst && hasInput x
            return $ err (getId redir) 2189 "You can't have | between this redirection and the command it should apply to."

        _ -> return ()
  where
    hasInput (T_Redirecting _ redirs _) = any isInput redirs
    hasInput _ = False
    copiesStdin (T_Redirecting _ [T_FdRedirect _ fd (T_IoDuplicate _ (T_GREATAND _) target)] _) =
        fd `elem` ["", "1"] && target `elem` ["1", "2"]
    copiesStdin _ = False
    isInput (T_FdRedirect _ _ op) =
        case op of
            T_IoFile _ (T_Less _) _ -> True
            T_HereString {} -> True
            T_HereDoc {} -> True
            _ -> False
    isInput _ = False
    isInExpansion t =
        case NE.tail $ getPath (parentMap params) t of
            T_DollarExpansion _ [_] : _ -> True
            T_Backticked _ [_] : _ -> True
            t@T_Annotation {} : _ -> isInExpansion t
            _ -> False
    getDanglingRedirect token =
        case token of
            T_Redirecting _ (first:_) (T_SimpleCommand _ [] []) -> return first
            _ -> Nothing


prop_checkArrayAssignmentIndices1 = verifyTree checkArrayAssignmentIndices "declare -A foo; foo=(bar)"
prop_checkArrayAssignmentIndices2 = verifyNotTree checkArrayAssignmentIndices "declare -a foo; foo=(bar)"
prop_checkArrayAssignmentIndices3 = verifyNotTree checkArrayAssignmentIndices "declare -A foo; foo=([i]=bar)"
prop_checkArrayAssignmentIndices4 = verifyTree checkArrayAssignmentIndices "typeset -A foo; foo+=(bar)"
prop_checkArrayAssignmentIndices5 = verifyTree checkArrayAssignmentIndices "arr=( [foo]= bar )"
prop_checkArrayAssignmentIndices6 = verifyTree checkArrayAssignmentIndices "arr=( [foo] = bar )"
prop_checkArrayAssignmentIndices7 = verifyNotTree checkArrayAssignmentIndices "arr=( var=value )"
prop_checkArrayAssignmentIndices8 = verifyNotTree checkArrayAssignmentIndices "arr=( [foo]=bar )"
prop_checkArrayAssignmentIndices9 = verifyNotTree checkArrayAssignmentIndices "arr=( [foo]=\"\" )"
prop_checkArrayAssignmentIndices10 = verifyTree checkArrayAssignmentIndices "declare -A arr; arr=( var=value )"
prop_checkArrayAssignmentIndices11 = verifyTree checkArrayAssignmentIndices "arr=( 1=value )"
prop_checkArrayAssignmentIndices12 = verifyTree checkArrayAssignmentIndices "arr=( $a=value )"
prop_checkArrayAssignmentIndices13 = verifyTree checkArrayAssignmentIndices "arr=( $((1+1))=value )"
prop_checkArrayAssignmentIndicesZsh1 = verifyNotTree checkArrayAssignmentIndices "#!/bin/zsh\nopts=( {-O,--out}='[file]:file' -S = )"
prop_checkArrayAssignmentIndicesZsh2 = verifyTree checkArrayAssignmentIndices "#!/bin/zsh\narr=( [foo] = bar )"
prop_checkArrayAssignmentIndicesZsh3 = verifyTree checkArrayAssignmentIndices "#!/bin/zsh\narr=( $a=value 1=x )"
prop_checkArrayAssignmentIndices14 = verifyNotTree checkArrayAssignmentIndices "#!/bin/zsh\ntypeset -A h; h=(k1 v1 k2 v2)"
checkArrayAssignmentIndices params root =
    runNodeAnalysis check params root
  where
    assocs = getAssociativeArrays root
    check _ t =
        case t of
            T_Assignment _ _ name [] (T_Array _ list) ->
                let isAssoc = name `elem` assocs in
                    mapM_ (uncurry $ checkElement isAssoc) $ zip (Nothing : map Just list) list
            _ -> return ()

    checkElement isAssociative previous t =
        case t of
            T_IndexedElement _ _ (T_Literal id "") ->
                warn id 2192 "This array element has no value. Remove spaces after = or use \"\" for empty string."
            T_IndexedElement {} ->
                return ()

            T_NormalWord _ parts ->
                let literalEquals = do
                    T_Literal id str <- parts
                    let (before, after) = break ('=' ==) str
                    guard $ all isDigit before && not (null after)
                    guard $ shellType params /= Zsh || mayBeIndex previous parts id
                    return $ warnWithFix id 2191 "The = here is literal. To assign by index, use ( [index]=value ) with no spaces. To keep as literal, quote it." (surroundWith id params "\"")
                in
                    -- zsh's associative arrays also take key value pairs, h=(k1 v1 k2 v2)
                    if null literalEquals && isAssociative && shellType params /= Zsh
                    then warn (getId t) 2190 "Elements in associative arrays need index, e.g. array=( [index]=value ) ."
                    else sequence_ literalEquals

            _ -> return ()

    -- zsh: {-o,--out}='[description]' and the = in (-S = -q) are words. Only
    -- numbers and expansions before the =, or a [foo] before a lone one, look
    -- like an index.
    mayBeIndex previous parts id =
        case parts of
            [T_Literal _ "="] -> maybe False (("[" `isPrefixOf`) . concat . oversimplify) previous
            _ -> all isExpansionPart $ takeWhile ((/= id) . getId) parts
    isExpansionPart x =
        case x of
            T_DollarBraced {} -> True
            T_DollarArithmetic {} -> True
            T_DollarExpansion {} -> True
            T_DoubleQuoted _ xs -> all isExpansionPart xs
            _ -> False


prop_checkUnmatchableCases1 = verify checkUnmatchableCases "case foo in bar) true; esac"
prop_checkUnmatchableCases2 = verify checkUnmatchableCases "case foo-$bar in ??|*) true; esac"
prop_checkUnmatchableCases3 = verify checkUnmatchableCases "case foo in foo) true; esac"
prop_checkUnmatchableCases4 = verifyNot checkUnmatchableCases "case foo-$bar in foo*|*bar|*baz*) true; esac"
prop_checkUnmatchableCases5 = verify checkUnmatchableCases "case $f in *.txt) true;; f??.txt) false;; esac"
prop_checkUnmatchableCases6 = verifyNot checkUnmatchableCases "case $f in ?*) true;; *) false;; esac"
prop_checkUnmatchableCases7 = verifyNot checkUnmatchableCases "case $f in $(x)) true;; asdf) false;; esac"
prop_checkUnmatchableCases8 = verify checkUnmatchableCases "case $f in cow) true;; bar|cow) false;; esac"
prop_checkUnmatchableCases9 = verifyNot checkUnmatchableCases "case $f in x) true;;& x) false;; esac"
checkUnmatchableCases params t =
    case t of
        T_CaseExpression _ word list -> do
            -- Check all patterns for whether they can ever match
            let allpatterns  = concatMap snd3 list
            -- Check only the non-fallthrough branches for shadowing
            let breakpatterns = concatMap snd3 $ filter (\x -> fst3 x == CaseBreak) list

            if isConstant word
                then warn (getId word) 2194
                        "This word is constant. Did you forget the $ on a variable?"
                else mapM_ (check $ wordToPseudoGlob word) allpatterns

            let exactGlobs = tupMap wordToExactPseudoGlob breakpatterns
            let fuzzyGlobs = tupMap wordToPseudoGlob breakpatterns
            let dominators = zip exactGlobs (tails $ drop 1 fuzzyGlobs)

            mapM_ checkDoms dominators

        _ -> return ()
  where
    fst3 (x,_,_) = x
    snd3 (_,x,_) = x
    tp = tokenPositions params
    check target candidate = unless (pseudoGlobsCanOverlap target $ wordToPseudoGlob candidate) $
        warn (getId candidate) 2195
            "This pattern will never match the case statement's word. Double check them."

    tupMap f l = map (\x -> (x, f x)) l
    checkDoms ((glob, Just x), rest) =
        forM_ (find (\(_, p) -> x `pseudoGlobIsSuperSetof` p) rest) $
            \(first,_) -> do
                warn (getId glob) 2221 $ "This pattern always overrides a later one" <> patternContext (getId first)
                warn (getId first) 2222 $ "This pattern never matches because of a previous pattern" <> patternContext (getId glob)
      where
        patternContext :: Id -> String
        patternContext id =
            case posLine . fst <$> Map.lookup id tp of
              Just l -> " on line " <> show l <> "."
              _      -> "."
    checkDoms _ = return ()


prop_checkSubshellAsTest1 = verify checkSubshellAsTest "( -e file )"
prop_checkSubshellAsTest2 = verify checkSubshellAsTest "( 1 -gt 2 )"
prop_checkSubshellAsTest3 = verifyNot checkSubshellAsTest "( grep -c foo bar )"
prop_checkSubshellAsTest4 = verifyNot checkSubshellAsTest "[ 1 -gt 2 ]"
prop_checkSubshellAsTest5 = verify checkSubshellAsTest "( -e file && -x file )"
prop_checkSubshellAsTest6 = verify checkSubshellAsTest "( -e file || -x file && -t 1 )"
prop_checkSubshellAsTest7 = verify checkSubshellAsTest "( ! -d file )"
checkSubshellAsTest _ t =
    case t of
        T_Subshell id [w] -> check id w
        _ -> return ()
  where
    check id t = case t of
        (T_Banged _ w) -> check id w
        (T_AndIf _ w _) -> check id w
        (T_OrIf _ w _) -> check id w
        (T_Pipeline _ _ [T_Redirecting _ _ (T_SimpleCommand _ [] (first:second:_))]) ->
            checkParams id first second
        _ -> return ()


    checkParams id first second = do
        when (maybe False (`elem` unaryTestOps) $ getLiteralString first) $
            err id 2204 "(..) is a subshell. Did you mean [ .. ], a test expression?"
        when (maybe False (`elem` binaryTestOps) $ getLiteralString second) $
            warn id 2205 "(..) is a subshell. Did you mean [ .. ], a test expression?"


prop_checkSplittingInArrays1 = verify checkSplittingInArrays "a=( $var )"
prop_checkSplittingInArrays2 = verify checkSplittingInArrays "a=( $(cmd) )"
prop_checkSplittingInArrays3 = verifyNot checkSplittingInArrays "a=( \"$var\" )"
prop_checkSplittingInArrays4 = verifyNot checkSplittingInArrays "a=( \"$(cmd)\" )"
prop_checkSplittingInArrays5 = verifyNot checkSplittingInArrays "a=( $! $$ $# )"
prop_checkSplittingInArrays6 = verifyNot checkSplittingInArrays "a=( ${#arr[@]} )"
prop_checkSplittingInArrays7 = verifyNot checkSplittingInArrays "a=( foo{1,2} )"
prop_checkSplittingInArrays8 = verifyNot checkSplittingInArrays "a=( * )"
prop_checkSplittingInArrays9 = verifyNot checkSplittingInArrays "#!/bin/zsh\na=( $var )"
prop_checkSplittingInArrays10 = verify checkSplittingInArrays "#!/bin/zsh\na=( $(cmd) )"
prop_checkSplittingInArraysZshNewlines = verifyNot checkSplittingInArrays
    "#!/bin/zsh\nIFS=$'\\n'\na=( $(cmd) )"
prop_checkSplittingInArraysZshSpace = verify checkSplittingInArrays
    "#!/bin/zsh\nIFS=' '\na=( $(cmd) )"
prop_checkSplittingInArraysZshIntervening = verify checkSplittingInArrays
    "#!/bin/zsh\nIFS=$'\\n'\nset_separator\na=( $(cmd) )"
prop_checkSplittingInArraysZshAffix = verify checkSplittingInArrays
    "#!/bin/zsh\nIFS=$'\\n'\na=( prefix$(cmd) )"
prop_checkSplittingInArraysZshGlob = verify checkSplittingInArrays
    "#!/bin/zsh\nsetopt globsubst; IFS=$'\\n'; a=( $(cmd) )"
prop_checkSplittingInArraysZshSeq = verifyNot checkSplittingInArrays
    "#!/bin/zsh\na=( $(seq 1 4) )"
prop_checkSplittingInArraysZshSeqFormat = verify checkSplittingInArrays
    "#!/bin/zsh\na=( $(seq -f 'entry %g' 4) )"
prop_checkSplittingInArraysZshSeqAffix = verify checkSplittingInArrays
    "#!/bin/zsh\na=( -Dtest=$(seq 1 4) )"
prop_checkSplittingInArraysZshSeqCustomIFS = verify checkSplittingInArrays
    "#!/bin/zsh\nIFS=1; a=( $(seq 1 4) )"
prop_checkSplittingInArraysBashSeq = verify checkSplittingInArrays
    "#!/bin/bash\na=( $(seq 1 4) )"
prop_checkSplittingInArraysZshSameAssignment = verifyNot checkSplittingInArrays
    "#!/bin/zsh\nIFS=$'\\n' a=( $(cmd) )"
prop_checkSplittingInArraysZshLaterIFS = verify checkSplittingInArrays
    "#!/bin/zsh\na=( $(cmd) ) IFS=$'\\n'"
prop_checkSplittingInArraysZshJoinedTr = verifyNot checkSplittingInArrays
    "#!/bin/zsh\na=( $(list | tr '\\n' ' ') )"
prop_checkSplittingInArraysZshJoinedTrColon = verify checkSplittingInArrays
    "#!/bin/zsh\na=( $(list | tr '\\n' ':') )"
prop_checkSplittingInArraysZshJoinedFunction = verifyNot checkSplittingInArrays
    "#!/bin/zsh\nemit() { local -a choices=(x y); echo ${choices[@]}; }; a=( $(emit) )"
prop_checkSplittingInArraysZshSeparateLines = verify checkSplittingInArrays
    "#!/bin/zsh\nemit() { local -a choices=(x y); print -l -- ${choices[@]}; }; a=( $(emit) )"
prop_checkSplittingInArraysZshJoinedWithOtherOutput = verify checkSplittingInArrays
    "#!/bin/zsh\nemit() { print 'multiword label'; local -a choices=(x y); echo ${choices[@]}; }; a=( $(emit) )"
prop_checkSplittingInArraysZshJoinedAffix = verify checkSplittingInArrays
    "#!/bin/zsh\na=( prefix$(list | tr '\\n' ' ') )"
prop_checkSplittingInArraysBashJoined = verify checkSplittingInArrays
    "#!/bin/bash\na=( $(list | tr '\\n' ' ') )"
checkSplittingInArrays params = checkArray
  where
    checkArray t@(T_Array _ elements) = mapM_ (check t) elements
    checkArray _ = return ()
    check t word = case word of
        T_NormalWord _ parts -> mapM_ (checkPart t parts) parts
        _ -> return ()
    checkPart t parts part = case part of
        T_DollarExpansion {} -> forCommand t parts part
        T_DollarBraceCommandExpansion {} -> forCommand t parts part
        T_Backticked {} -> forCommand t parts part
        T_DollarBraced id _ str |
            not (isNativeZsh params) -- zsh doesn't split or glob $var
            && not (isCountingReference part)
            && not (isQuotedAlternativeReference part)
            && getBracedReference (concat $ oversimplify str) `notElem` variablesWithoutSpaces
            -> warn id 2206 $
                if shellType params == Ksh
                then "Quote to prevent word splitting/globbing, or split robustly with read -A or while read."
                else "Quote to prevent word splitting/globbing, or split robustly with mapfile or read -a."
        _ -> return ()

    forCommand t parts part =
        unless (isNativeZsh params && length parts == 1
                && (sameAssignmentIFS t || newlineIFS t || numericSequence part || joinedOutput part)) $
            warn (getId part) 2207 $
                case shellType params of
                    Ksh -> "Prefer read -A or while read to split command output (or quote to avoid splitting)."
                    Zsh -> "Prefer ${(f)\"$(cmd)\"} to split command output into lines (or quote to avoid splitting)."
                    _ -> "Prefer mapfile or read -a to split command output (or quote to avoid splitting)."

    -- Only a standalone, immediately preceding IFS assignment proves the
    -- separator here. Calls, other assignments and branches can change it.
    newlineIFS t = fromMaybe False $ do
        T_Assignment _ _ _ [] _ : T_SimpleCommand _ [_] [] :
            T_Redirecting _ [] _ : pipeline@(T_Pipeline _ [] [_]) : block : _ <-
                return $ NE.tail $ getPath (parentMap params) t
        commands <- find (any ((== getId pipeline) . getId)) $ sequences block
        previous <- listToMaybe $ reverse $ takeWhile ((/= getId pipeline) . getId) commands
        T_SimpleCommand _ [T_Assignment _ Assign "IFS" [] value] [] <- loneCommand previous
        return $ getLiteralString value == Just "\n"
    -- zsh also applies an earlier IFS assignment in this assignment-only
    -- command, as in IFS=$'\n' a=( $(cmd) ).
    sameAssignmentIFS t =
        case NE.tail $ getPath (parentMap params) t of
            assignment@(T_Assignment _ _ name [] _) :
                T_SimpleCommand _ [T_Assignment _ Assign "IFS" [] ifs, array] [] : _ ->
                    name /= "IFS" && getId array == getId assignment && getLiteralString ifs == Just "\n"
            _ -> False
    sequences (T_CaseExpression _ _ items) = [cmds | (_, _, cmds) <- items]
    sequences block = getCommandSequences block

    -- A plain decimal seq prints one number per line. A format, separator,
    -- shadowed command or affix on the substitution can change the elements.
    numericSequence (T_DollarExpansion _ [pipeline]) = fromMaybe False $ do
        cmd <- loneCommand pipeline
        guard $ getCommandName cmd == Just "seq" && unshadowed "seq" && noAssignedIFS
        argv <- getCommandArgv cmd
        values <- mapM getLiteralString $ drop 1 argv
        return $ not (null values) && all decimal values
    numericSequence _ = False
    joinedOutput (T_DollarExpansion _ [T_Pipeline _ _ commands]) =
        spaceSeparator && (spaceTranslation || listFunction)
      where
        argv = case reverse commands of
            T_Redirecting _ [] cmd : _ -> getCommandArgv cmd
            _ -> Nothing
        spaceTranslation = fromMaybe False $ do
            [cmd, from, to] <- argv
            guard $ getUnquotedLiteral cmd == Just "tr" && unshadowed "tr"
            return $ getLiteralString from `elem` [Just "\\n", Just "\n"] && getLiteralString to == Just " "
        listFunction = fromMaybe False $ do
            [_] <- return commands
            cmd:_ <- argv
            name <- getUnquotedLiteral cmd
            guard $ Map.notMember name scriptAliases && unshadowed "echo"
            fId <- Map.lookup name scriptFunctions
            T_Function _ _ _ _ (T_BraceGroup _ body) <- Map.lookup fId (idMap params)
            lastStatement : earlier <- return $ reverse body
            guard $ not (any hasOtherOutput earlier)
            lastCmd <- loneCommand lastStatement
            [echoCmd, items] <- getCommandArgv lastCmd
            [T_DollarBraced _ _ param] <- return $ getWordParts items
            source <- getGlobOrLiteralString param
            let (var, rest) = span isVariableChar source
            return $ getUnquotedLiteral echoCmd == Just "echo" && isVariableName var && rest == "[@]"
    joinedOutput _ = False
    hasOtherOutput cmd =
        maybe False (`elem` ["print", "echo", "printf", "return", "exit"]) (getCommandName cmd)
        || case cmd of
            T_Pipeline _ _ list -> any hasOtherOutput list
            T_Redirecting _ _ inner -> hasOtherOutput inner
            T_AndIf _ left right -> hasOtherOutput left || hasOtherOutput right
            T_OrIf _ left right -> hasOtherOutput left || hasOtherOutput right
            T_CaseExpression _ _ cases -> any (\(_, _, body) -> any hasOtherOutput body) cases
            _ -> any (any hasOtherOutput) $ getCommandSequences cmd
    -- Explicit newlines-to-spaces or a final echo of an array signal a word
    -- list. Retain the check when a visible IFS assignment removes spaces.
    spaceSeparator = all preservesSpace $ variableFlow params
    preservesSpace (Assignment (_, T_Assignment _ Assign "IFS" [] value, "IFS", _)) =
        maybe False (' ' `elem`) (getLiteralString value)
    preservesSpace item = not (assignsIFS item)
    scriptFunctions = functions $ rootNode params
    scriptAliases = aliases $ rootNode params
    unshadowed name = Map.notMember name scriptFunctions && Map.notMember name scriptAliases
    noAssignedIFS = not (any assignsIFS $ variableFlow params)
    assignsIFS (Assignment (_, _, "IFS", _)) = True
    assignsIFS _ = False
    decimal s = not (null s) && all (`elem` "0123456789") s
    loneCommand (T_Pipeline _ [] [T_Redirecting _ [] cmd]) = Just cmd
    loneCommand _ = Nothing


prop_checkRedirectionToNumber1 = verify checkRedirectionToNumber "( 1 > 2 )"
prop_checkRedirectionToNumber2 = verify checkRedirectionToNumber "foo 1>2"
prop_checkRedirectionToNumber3 = verifyNot checkRedirectionToNumber "echo foo > '2'"
prop_checkRedirectionToNumber4 = verifyNot checkRedirectionToNumber "foo 1>&2"
checkRedirectionToNumber _ t = case t of
    T_IoFile id _ word -> sequence_ $ do
        file <- getUnquotedLiteral word
        guard $ all isDigit file
        return $ warn id 2210 "This is a file redirection. Was it supposed to be a comparison or fd operation?"
    _ -> return ()

prop_checkGlobAsCommand1 = verify checkGlobAsCommand "foo*"
prop_checkGlobAsCommand2 = verify checkGlobAsCommand "$(var[i])"
prop_checkGlobAsCommand3 = verifyNot checkGlobAsCommand "echo foo*"
checkGlobAsCommand _ t = case t of
    T_SimpleCommand _ _ (first:_)
        | isGlob first ->
            warn (getId first) 2211 "This is a glob used as a command name. Was it supposed to be in ${..}, array, or is it missing quoting?"
    _ -> return ()


prop_checkFlagAsCommand1 = verify checkFlagAsCommand "-e file"
prop_checkFlagAsCommand2 = verify checkFlagAsCommand "foo\n  --bar=baz"
prop_checkFlagAsCommand3 = verifyNot checkFlagAsCommand "'--myexec--' args"
prop_checkFlagAsCommand4 = verifyNot checkFlagAsCommand "var=cmd --arg"  -- Handled by SC2037
prop_checkFlagAsCommand5 = verifyNot checkFlagAsCommand "#!/bin/zsh\n-ftb-fzf --height 10\nfoo | -fast-highlight-init"
prop_checkFlagAsCommand6 = verify checkFlagAsCommand "#!/bin/zsh\n-e file"
prop_checkFlagAsCommand7 = verify checkFlagAsCommand "#!/bin/bash\n-ftb-fzf"
prop_checkFlagAsCommandZshDefined = verifyNot checkFlagAsCommand "#!/bin/zsh\n--plugin-git () { git \"$@\"; }\n--plugin-git pull"
prop_checkFlagAsCommandZshUndefined = verify checkFlagAsCommand "#!/bin/zsh\nfoo () { git \"$@\"; }\n--plugin-git pull"
prop_checkFlagAsCommandZshRemoved = verify checkFlagAsCommand
    "#!/bin/zsh\n--plugin-git() { :; }; unfunction -- --plugin-git; --plugin-git pull"
prop_checkFlagAsCommandBashDefined = verify checkFlagAsCommand "#!/bin/bash\n--plugin-git () { git \"$@\"; }\n--plugin-git pull"
prop_checkFlagAsCommandZshComputed = verifyNot checkFlagAsCommand
    "#!/bin/zsh\n-antigen-bundle-execute() { :; }; -antigen-$ext-execute && print ok"
prop_checkFlagAsCommandZshComputedWithoutDefinition = verify checkFlagAsCommand
    "#!/bin/zsh\nfoo\n-output-path-$name"
prop_checkFlagAsCommandZshFlagValue = verify checkFlagAsCommand "#!/bin/zsh\n-o$opt file"
prop_checkFlagAsCommandBashComputed = verify checkFlagAsCommand "#!/bin/bash\n-antigen-$ext-execute"
checkFlagAsCommand params t = case t of
    T_SimpleCommand _ [] (first:_)
        | isUnquotedFlag first && not (isZshDashFunction first) ->
            warn (getId first) 2215 "This flag is used as a command name. Bad line break or missing [ .. ]?"
    _ -> return ()
  where
    -- zsh plugins name helper functions like -ftb-fzf or -fast-highlight-init,
    -- which a single option never looks like. Antigen also defines --plugin-git
    -- and calls -antigen-$ext-execute.
    isZshDashFunction word = shellType params == Zsh &&
        (maybe False isDashName (getLiteralString word) || hasDashPrefix word)
    isDashName name = name `matches` dashFunction ||
        S.member name (definedNames params) && not (removedImmediatelyBefore name)
    removedImmediatelyBefore name = fromMaybe False $ do
        statement <- find isStatement . NE.toList $ getPath (parentMap params) t
        earlier <- Map.lookup (getId statement) (zshPriorStatements params)
        T_Pipeline _ [] [T_Redirecting _ [] command] <- return earlier
        cmd : args <- getCommandArgv command
        let literals = map getLiteralString args
            operands = dropWhile (== Just "--") literals
        return $ case getLiteralString cmd of
            Just "unfunction" -> Just name `elem` operands
            Just "unset" | Just "-f" : rest <- literals ->
                Just name `elem` dropWhile (== Just "--") rest
            _ -> False
    isStatement T_Pipeline {} = True
    isStatement _ = False
    hasDashPrefix word = case word of
        T_NormalWord _ [T_Literal _ prefix, T_DollarBraced _ _ part, T_Literal _ suffix]
            | prefix `matches` dashPrefix, isVariableName (concat $ oversimplify part) ->
                let (_, later) = S.split prefix (definedNames params)
                    candidates = takeWhile (prefix `isPrefixOf`) $ S.toAscList later
                in any (\name -> suffix `isSuffixOf` name && length name > length prefix + length suffix) candidates
        _ -> False
    dashFunction = mkRegex "^-[A-Za-z][A-Za-z0-9_]*-[A-Za-z0-9_-]+$"
    dashPrefix = mkRegex "^-[A-Za-z][A-Za-z0-9_-]*-$"


prop_checkEmptyCondition1 = verify checkEmptyCondition "if [ ]; then ..; fi"
prop_checkEmptyCondition2 = verifyNot checkEmptyCondition "[ foo -o bar ]"
checkEmptyCondition _ t = case t of
    TC_Empty id _ -> style id 2212 "Use 'false' instead of empty [/[[ conditionals."
    _ -> return ()

prop_checkPipeToNowhere1 = verify checkPipeToNowhere "foo | echo bar"
prop_checkPipeToNowhere2 = verify checkPipeToNowhere "basename < file.txt"
prop_checkPipeToNowhere3 = verify checkPipeToNowhere "printf 'Lol' <<< str"
prop_checkPipeToNowhere4 = verify checkPipeToNowhere "printf 'Lol' << eof\nlol\neof\n"
prop_checkPipeToNowhere5 = verifyNot checkPipeToNowhere "echo foo | xargs du"
prop_checkPipeToNowhere6 = verifyNot checkPipeToNowhere "ls | echo $(cat)"
prop_checkPipeToNowhere7 = verifyNot checkPipeToNowhere "echo foo | var=$(cat) ls"
prop_checkPipeToNowhere9 = verifyNot checkPipeToNowhere "mv -i f . < /dev/stdin"
prop_checkPipeToNowhere10 = verify checkPipeToNowhere "ls > file | grep foo"
prop_checkPipeToNowhere11 = verify checkPipeToNowhere "ls | grep foo < file"
prop_checkPipeToNowhere12 = verify checkPipeToNowhere "ls > foo > bar"
prop_checkPipeToNowhere13 = verify checkPipeToNowhere "ls > foo 2> bar > baz"
prop_checkPipeToNowhere14 = verify checkPipeToNowhere "ls > foo &> bar"
prop_checkPipeToNowhere15 = verifyNot checkPipeToNowhere "ls > foo 2> bar |& grep 'No space left'"
prop_checkPipeToNowhere16 = verifyNot checkPipeToNowhere "echo World | cat << EOF\nhello $(cat)\nEOF\n"
prop_checkPipeToNowhere17 = verify checkPipeToNowhere "echo World | cat << 'EOF'\nhello $(cat)\nEOF\n"
prop_checkPipeToNowhere18 = verifyNot checkPipeToNowhere "ls 1>&3 3>&1 3>&- | wc -l"
prop_checkPipeToNowhere19 = verifyNot checkPipeToNowhere "find . -print0 | du --files0-from=/dev/stdin"
prop_checkPipeToNowhere20 = verifyNot checkPipeToNowhere "find . | du --exclude-from=/dev/fd/0"
prop_checkPipeToNowhere21 = verifyNot checkPipeToNowhere "yes | cp -ri foo/* bar"
prop_checkPipeToNowhere22 = verifyNot checkPipeToNowhere "yes | rm --interactive *"
prop_checkPipeToNowhere23 = verifyNot checkPipeToNowhere "#!/bin/zsh\nls > file | grep foo\nls > foo > bar"
prop_checkPipeToNowhereZshMultios1 = verifyNot checkPipeToNowhere "#!/bin/zsh\nsetopt ksharrays\nprint hi > out.txt | tr a-z A-Z"
prop_checkPipeToNowhereZshMultios2 = verify checkPipeToNowhere "#!/bin/zsh\nunsetopt multios\nprint hi > out.txt | tr a-z A-Z"
prop_checkPipeToNowhere24 = verify checkPipeToNowhere "#!/bin/zsh\nbasename < file.txt"

data PipeType = StdoutPipe | StdoutStderrPipe | NoPipe deriving (Eq)
checkPipeToNowhere :: Parameters -> Token -> WriterT [TokenComment] Identity ()
checkPipeToNowhere params t =
    case t of
        T_Pipeline _ pipes cmds ->
            mapM_ checkPipe $ commandsWithContext pipes cmds
        T_Redirecting _ redirects cmd | any redirectsStdin redirects -> checkRedir cmd
        _ -> return ()
  where
    checkPipe (input, stage, output) = do
        let hasConsumers = hasAdditionalConsumers stage
        let hasProducers = hasAdditionalProducers stage

        sequence_ $ do
            cmd <- getCommand stage
            name <- getCommandBasename cmd
            guard $ name `elem` nonReadingCommands
            guard $ not hasConsumers && input /= NoPipe
            guard . not $ commandSpecificException name cmd

            -- Confusing echo for cat is so common that it's worth a special case
            let suggestion =
                    if name == "echo"
                    then "Did you want 'cat' instead?"
                    else "Wrong command or missing xargs?"
            return $ warn (getId cmd) 2216 $
                "Piping to '" ++ name ++ "', a command that doesn't read stdin. " ++ suggestion

        sequence_ $ do
            T_Redirecting _ redirs cmd <- return stage
            fds <- mapM getRedirectionFds redirs

            let fdAndToken :: [(Integer, Token)]
                fdAndToken =
                  concatMap (\(list, redir) -> map (\n -> (n, redir)) list) $
                    zip fds redirs

            let fdMap =
                  Map.fromListWith (++) $
                    map (\(a,b) -> (a,[b])) fdAndToken

            let inputWarning = sequence_ $ do
                    guard . not $ hasZshMultios params -- zsh's MULTIOS reads both
                    guard $ input /= NoPipe && not hasConsumers
                    (override:_) <- Map.lookup 0 fdMap
                    return $ err (getOpId override) 2259 $
                        "This redirection overrides piped input. To use both, merge or pass filenames."

            -- Only produce output warnings for regular pipes, since these are
            -- way more common, and  `foo > out 2> err |& foo` can still write
            -- to stderr if the files fail to open
            let outputWarning = sequence_ $ do
                    guard . not $ hasZshMultios params -- zsh's MULTIOS writes to both
                    guard $ output == StdoutPipe && not hasProducers
                    (override:_) <- Map.lookup 1 fdMap
                    return $ err (getOpId override) 2260 $
                        "This redirection overrides the output pipe. Use 'tee' to output to both."

            return $ do
                inputWarning
                outputWarning
                unless (hasZshMultios params) $ mapM_ warnAboutDupes $ Map.assocs fdMap

    commandSpecificException name cmd =
        case name of
            "du" -> any ((`elem` ["exclude-from", "files0-from"]) . snd) $ getAllFlags cmd
            _ | name `elem` interactiveFlagCmds -> hasInteractiveFlag cmd
            _ -> False

    warnAboutDupes (n, list@(_:_:_)) =
        forM_ list $ \c -> err (getOpId c) 2261 $
            "Multiple redirections compete for " ++ str n ++ ". Use cat, tee, or pass filenames instead."
    warnAboutDupes _ = return ()

    alternative =
        if shellType params `elem` [Bash, Ksh]
        then "process substitutions or temp files"
        else "temporary files"

    str n =
        case n of
            0 -> "stdin"
            1 -> "stdout"
            2 -> "stderr"
            _ -> "FD " ++ show n

    checkRedir cmd = sequence_ $ do
        name <- getCommandBasename cmd
        guard $ name `elem` nonReadingCommands
        guard . not $ hasAdditionalConsumers cmd
        guard . not $ name `elem` interactiveFlagCmds && hasInteractiveFlag cmd
        let suggestion =
                if name == "echo"
                then "Did you want 'cat' instead?"
                else "Bad quoting, wrong command or missing xargs?"
        return $ warn (getId cmd) 2217 $
            "Redirecting to '" ++ name ++ "', a command that doesn't read stdin. " ++ suggestion

    -- Could any words in a SimpleCommand consume stdin (e.g. echo "$(cat)")?
    hasAdditionalConsumers = treeContains mayConsume
    -- Could any words in a SimpleCommand produce stdout? E.g. >(tee foo)
    hasAdditionalProducers = treeContains mayProduce
    treeContains pred t = isNothing $
        doAnalysis (guard . not . pred) t

    interactiveFlagCmds = [ "cp", "mv", "rm" ]
    hasInteractiveFlag cmd = cmd `hasFlag` "i" || cmd `hasFlag` "interactive"

    mayConsume t =
        case t of
            T_ProcSub _ "<" _ -> True
            T_Backticked {} -> True
            T_DollarExpansion {} -> True
            _ -> False

    mayProduce t =
        case t of
            T_ProcSub _ ">" _ -> True
            _ -> False

    getOpId t =
        case t of
            T_FdRedirect _ _ x -> getOpId x
            T_IoFile _ op _ -> getId op
            _ -> getId t

    getRedirectionFds t =
        case t of
            T_FdRedirect _ "" x -> getDefaultFds x
            T_FdRedirect _ "&" _ -> return [1, 2]
            T_FdRedirect _ num x | all isDigit num ->
                -- Don't report the number unless we know what it is.
                -- This avoids triggering on 3>&1 1>&3
                getDefaultFds x *> return [read num]
            -- Don't bother with {fd}>42 and such
            _ -> Nothing

    getDefaultFds redir =
        case redir of
            T_HereDoc {} -> return [0]
            T_HereString {} -> return [0]
            T_IoFile _ op _ ->
                case op of
                    T_Less {} -> return [0]
                    T_Greater {} -> return [1]
                    T_DGREAT {} -> return [1]
                    T_GREATAND {} -> return [1, 2]
                    T_CLOBBER {} -> return [1]
                    T_IoDuplicate _ op "-" -> getDefaultFds op
                    _ -> Nothing
            _ -> Nothing

    redirectsStdin t =
        fromMaybe False $ do
            fds <- getRedirectionFds t
            return $ 0 `elem` fds

    pipeType t =
        case t of
            T_Pipe _ "|" -> StdoutPipe
            T_Pipe _ "|&" -> StdoutStderrPipe
            _ -> NoPipe

    commandsWithContext pipes cmds =
        let pipeTypes = map pipeType pipes
            inputs = NoPipe : pipeTypes
            outputs = pipeTypes ++ [NoPipe]
        in
            zip3 inputs cmds outputs

prop_checkUseBeforeDefinition1 = verifyTree checkUseBeforeDefinition "f; f() { true; }"
prop_checkUseBeforeDefinition2 = verifyNotTree checkUseBeforeDefinition "f() { true; }; f"
prop_checkUseBeforeDefinition3 = verifyNotTree checkUseBeforeDefinition "if ! mycmd --version; then mycmd() { true; }; fi"
prop_checkUseBeforeDefinition4 = verifyNotTree checkUseBeforeDefinition "mycmd || mycmd() { f; }"
prop_checkUseBeforeDefinition5 = verifyTree checkUseBeforeDefinition "false || mycmd; mycmd() { f; }"
prop_checkUseBeforeDefinition6 = verifyNotTree checkUseBeforeDefinition "f() { one; }; f; f() { two; }; f"
prop_checkUseBeforeDefinition7 = verifyNotTree checkUseBeforeDefinition "f() { true; }\nreturn\necho \"$(f)\"\necho \"$(f)\""
prop_checkUseBeforeDefinition8 = verifyNotTree checkUseBeforeDefinition "#!/usr/bin/env bats\n@test 'foo' { f; }\nf() { true; }"
prop_checkUseBeforeDefinition9 = verifyNotTree checkUseBeforeDefinition "#!/usr/bin/env bats\n@test 'foo' { f; }\nsetup() { f() { true; }; }"
prop_checkUseBeforeDefinition10 = verifyTree checkUseBeforeDefinition "#!/usr/bin/env bats\n@test 'foo' {\n f\n f() { true; }\n}"
prop_checkUseBeforeDefinition11 = verifyTree checkUseBeforeDefinition "#!/usr/bin/env bats\nf\n@test 'foo' { true; }\nf() { true; }"
prop_checkUseBeforeDefinition12 = verifyNotTree checkUseBeforeDefinition "setup() { f() { true; }; }; f; f() { true; }"
prop_checkUseBeforeDefinition13 = verifyNotTree checkUseBeforeDefinition "#!/usr/bin/env bats\nsetup() { f() { true; }; }\n@test \"a\" {\n  f\n}\n@test \"b\" {\n  f() { true; }\n}"
prop_checkUseBeforeDefinitionZsh1 = verifyNotTree checkUseBeforeDefinition "#!/bin/zsh\nautoload -Uz compinit; compinit; compinit() { true; }"
prop_checkUseBeforeDefinitionZsh2 = verifyTree checkUseBeforeDefinition "#!/bin/zsh\nautoload -Uz other; compinit; compinit() { true; }"
prop_checkUseBeforeDefinitionZshEarlierAutoload = verifyNotTree checkUseBeforeDefinition
    "#!/bin/zsh\nautoload -Uz load_config; foo; { bar; load_config; }; load_config() { :; }"
prop_checkUseBeforeDefinitionZshRemovedAutoload = verifyCodesTree checkUseBeforeDefinition [2218]
    "#!/bin/zsh\nautoload -Uz load_config; unfunction load_config; load_config; load_config() { :; }"
prop_checkUseBeforeDefinitionZshRemovedAutoloadWithUnset = verifyCodesTree checkUseBeforeDefinition [2218]
    "#!/bin/zsh\nautoload -Uz load_config; unset -f load_config; { load_config; }; load_config() { :; }"
prop_checkUseBeforeDefinitionZshLateAutoload = verifyCodesTree checkUseBeforeDefinition [2218]
    "#!/bin/zsh\nload_config; autoload -Uz load_config; load_config() { :; }"
prop_checkUseBeforeDefinitionZshConditionalAutoload = verifyCodesTree checkUseBeforeDefinition [2218]
    "#!/bin/zsh\n[[ -n $USE_AUTOLOAD ]] && autoload -Uz load_config\nload_config\nload_config() { :; }"
checkUseBeforeDefinition :: Parameters -> Token -> [TokenComment]
checkUseBeforeDefinition params t = fromMaybe [] $ do
    cfga <- cfgAnalysis params
    let funcs = execState (doAnalysis findFunction t) Map.empty
    -- Green cut: no point enumerating commands if there are no functions.
    guard . not $ Map.null funcs
    return $ execWriter $ doAnalysis (findInvocation cfga funcs) t
  where
    findFunction t =
        case t of
            T_Function id _ _ name _ -> modify (Map.insertWith (++) name [(id, isInBatsTest t)])
            _ -> return ()

    autoloadedBefore name call =
        listToMaybe (mapMaybe lookupRegistration $ NE.toList $ getPath (parentMap params) call) == Just True
      where
        lookupRegistration statement = Map.lookup (getId statement) earlierRegistrations >>= Map.lookup name

    -- Store only tracked names at each statement. The maps share unchanged
    -- entries across siblings and the latest registration or removal wins.
    earlierRegistrations = Map.fromList . execWriter $ doAnalysis (\block -> tell
        [ (getId statement, before)
        | statements <- getCommandSequences block
        , (statement, before) <- zip statements (scanl' updateRegistration Map.empty statements) ]) t
    updateRegistration before statement =
        case registrationChanges statement of
            Just (registered, names) -> foldl' (\m name -> Map.insert name registered m) before names
            Nothing -> before
    registrationChanges (T_Pipeline _ [] [T_Redirecting _ [] cmd@T_SimpleCommand {}]) = do
        headWord:args <- zshCommandWords cmd
        name <- getUnquotedLiteral headWord
        let (flags, operands) = span isFlag args
            names = mapMaybe getLiteralString operands
        case name of
            "autoload" | not (S.member name $ definedNames params), all autoloadFlag flags -> Just (True, names)
            "unfunction" | null flags || map getLiteralString flags == [Just "--"] -> Just (False, names)
            "unset" | map getLiteralString flags `elem` [[Just "-f"], [Just "-f", Just "--"]] -> Just (False, names)
            _ -> Nothing
    registrationChanges _ = Nothing
    autoloadFlag arg = case getLiteralString arg of
        Just "--" -> True
        Just ('-':flags@(_:_)) -> all (`elem` "Uzk") flags
        _ -> False

    isInBatsTest t = any isBatsTest $ getPath (parentMap params) t
    isBatsTest t = case t of T_BatsTest {} -> True; _ -> False

    findInvocation cfga funcs t =
        case t of
            T_SimpleCommand id _ (cmd:_) -> sequence_ $ do
                name <- getLiteralString cmd
                definitions <- Map.lookup name funcs
                let invocations = map fst definitions
                -- Bats loads the whole file before running a test, so functions
                -- defined outside of tests are available in all of them.
                guard . not $ isInBatsTest t && any (not . snd) definitions
                -- Is the function definitely being defined later?
                -- Every definition has to be later: one whose order we can't
                -- determine, such as in a function nothing visibly invokes,
                -- may already have run.
                guard $ all (\c -> CF.doesPostDominate cfga c id) invocations
                -- Was one already defined, so it's actually a re-definition?
                guard . not $ any (\c -> CF.doesPostDominate cfga id c) invocations
                -- zsh: autoload defines it, and it may be replaced later
                guard . not $ shellType params == Zsh && autoloadedBefore name t
                return $ err id 2218 "This function is only defined later. Move the definition up."
            _ -> return ()

prop_checkForLoopGlobVariables1 = verify checkForLoopGlobVariables "for i in $var/*.txt; do true; done"
prop_checkForLoopGlobVariables2 = verifyNot checkForLoopGlobVariables "for i in \"$var\"/*.txt; do true; done"
prop_checkForLoopGlobVariables3 = verifyNot checkForLoopGlobVariables "for i in $var; do true; done"
prop_checkForLoopGlobVariablesZsh = verifyNot checkForLoopGlobVariables "#!/bin/zsh\nfor i in $var/*.txt; do true; done"
prop_checkForLoopGlobVariablesZsh2 = verify checkForLoopGlobVariables "#!/bin/zsh\nsetopt shwordsplit\nfor i in $var/*.txt; do true; done"
-- In native zsh, $var isn't split
checkForLoopGlobVariables params t = unless (isNativeZsh params) $
    case t of
        T_ForIn _ _ words _ -> mapM_ check words
        _ -> return ()
  where
    check (T_NormalWord _ parts) =
        when (any isGlob parts) $
            mapM_ suggest $ filter isQuoteableExpansion parts
    suggest t = info (getId t) 2231
        "Quote expansions in this for loop glob to prevent wordsplitting, e.g. \"$dir\"/*.txt ."


prop_checkSubshelledTests1 = verify checkSubshelledTests "a && ( [ b ] || ! [ c ] )"
prop_checkSubshelledTests2 = verify checkSubshelledTests "( [ a ] )"
prop_checkSubshelledTests3 = verify checkSubshelledTests "( [ a ] && [ b ] || test c )"
prop_checkSubshelledTests4 = verify checkSubshelledTests "( [ a ] && { [ b ] && [ c ]; } )"
prop_checkSubshelledTests5 = verifyNot checkSubshelledTests "( [[ ${var:=x} = y ]] )"
prop_checkSubshelledTests6 = verifyNot checkSubshelledTests "( [[ $((i++)) = 10 ]] )"
prop_checkSubshelledTests7 = verifyNot checkSubshelledTests "( [[ $((i+=1)) = 10 ]] )"
prop_checkSubshelledTests8 = verify checkSubshelledTests "# shellcheck disable=SC2234\nf() ( [[ x ]] )"
prop_checkSubshelledTestsZsh = verify checkSubshelledTests "#!/bin/zsh\n# shellcheck disable=SC2234\n() ( [[ -n $1 ]] ) arg"

checkSubshelledTests params t =
    case t of
        T_Subshell id list | all isTestStructure list && (not (hasAssignment t))  ->
            case () of
                -- Special case for if (test) and while (test)
                _ | isCompoundCondition (getPath (parentMap params) t) ->
                    style id 2233 "Remove superfluous (..) around condition to avoid subshell overhead."

                -- Special case for ([ x ]), except for func() ( [ x ] )
                _ | isSingleTest list && (not $ isFunctionBody (getPath (parentMap params) t)) ->
                    style id 2234 "Remove superfluous (..) around test command to avoid subshell overhead."

                -- General case for ([ x ] || [ y ] && etc)
                _ -> style id 2235 "Use { ..; } instead of (..) to avoid subshell overhead."
        _ -> return ()
  where

    isSingleTest cmds =
        case cmds of
            [c] | isTestCommand c -> True
            _ -> False

    isFunctionBody path =
        case path of
            (_ NE.:| f:_) -> isFunctionOrAnonymous f
            _ -> False

    isTestStructure t =
        case t of
            T_Banged _ t -> isTestStructure t
            T_AndIf _ a b -> isTestStructure a && isTestStructure b
            T_OrIf  _ a b -> isTestStructure a && isTestStructure b
            T_Pipeline _ [] [T_Redirecting _ _ cmd] ->
                case cmd of
                    T_BraceGroup _ ts -> all isTestStructure ts
                    T_Subshell   _ ts -> all isTestStructure ts
                    _ -> isTestCommand t
            _ -> isTestCommand t

    isTestCommand t =
        case t of
            T_Pipeline _ [] [T_Redirecting _ _ cmd] ->
                case cmd of
                    T_Condition {} -> True
                    _ -> cmd `isCommand` "test"
            _ -> False

    -- Check if a T_Subshell is used as a condition, e.g. if ( test )
    -- This technically also triggers for `if true; then ( test ); fi`
    -- but it's still a valid suggestion.
    isCompoundCondition chain =
        case dropWhile skippable (NE.tail chain) of
            T_IfExpression {}    : _ -> True
            T_WhileExpression {} : _ -> True
            T_UntilExpression {} : _ -> True
            _ -> False

    hasAssignment t = isNothing $ doAnalysis guardNotAssignment t
    guardNotAssignment t =
        case t of
            TA_Assignment {} -> Nothing
            TA_Unary _ s _ -> guard . not $ "++" `isInfixOf` s || "--" `isInfixOf` s
            T_DollarBraced _ _ l ->
                let str = concat $ oversimplify l
                    modifier = getBracedModifier str
                in
                    guard . not $ "=" `isPrefixOf` modifier || ":=" `isPrefixOf` modifier
            T_DollarBraceCommandExpansion {} -> Nothing
            _ -> Just ()

    -- Skip any parent of a T_Subshell until we reach something interesting
    skippable t =
        case t of
            T_Redirecting _ [] _ -> True
            T_Pipeline _ [] _ -> True
            T_Annotation {} -> True
            _ -> False

prop_checkUnnecessarilyInvertedTest1 = verify checkUnnecessarilyInvertedTest "[ ! -z $var ]"
prop_checkUnnecessarilyInvertedTest2 = verify checkUnnecessarilyInvertedTest "! [[ -n $var ]]"
prop_checkUnnecessarilyInvertedTest3 = verifyNot checkUnnecessarilyInvertedTest "! [ -x $var ]"
prop_checkUnnecessarilyInvertedTest4 = verifyNot checkUnnecessarilyInvertedTest "[[ ! -w $var ]]"
prop_checkUnnecessarilyInvertedTest5 = verifyNot checkUnnecessarilyInvertedTest "[ -z $var ]"
prop_checkUnnecessarilyInvertedTest6 = verify checkUnnecessarilyInvertedTest "! [ $var != foo ]"
prop_checkUnnecessarilyInvertedTest7 = verify checkUnnecessarilyInvertedTest "[[ ! $var == foo ]]"
prop_checkUnnecessarilyInvertedTest8 = verifyNot checkUnnecessarilyInvertedTest "! [[ $var =~ .* ]]"
prop_checkUnnecessarilyInvertedTest9 = verify checkUnnecessarilyInvertedTest "[ ! $var -eq 0 ]"
prop_checkUnnecessarilyInvertedTest10 = verify checkUnnecessarilyInvertedTest "! [[ $var -gt 3 ]]"
prop_checkUnnecessarilyInvertedTest11 = verify checkUnnecessarilyInvertedTest "test ! -n \"$1\""
prop_checkUnnecessarilyInvertedTest12 = verify checkUnnecessarilyInvertedTest "! test -z \"$1\""
prop_checkUnnecessarilyInvertedTest13 = verifyNot checkUnnecessarilyInvertedTest "test ! -x \"$1\""
prop_checkUnnecessarilyInvertedTest14 = verifyNot checkUnnecessarilyInvertedTest "test -n \"$1\""
prop_checkUnnecessarilyInvertedTest15 = verifyNot checkUnnecessarilyInvertedTest "! test -x \"$1\""
checkUnnecessarilyInvertedTest _ t =
    case t of
        TC_Unary _ _ "!" (TC_Unary _ _ op _) ->
            case op of
                "-n" -> style (getId t) 2236 "Use -z instead of ! -n."
                "-z" -> style (getId t) 2236 "Use -n instead of ! -z."
                _ -> return ()
        T_Banged _ (T_Pipeline _ _
          [T_Redirecting _ _ (T_Condition _ _ _ (TC_Unary _ _ op _))]) ->
            case op of
                "-n" -> style (getId t) 2237 "Use [ -z .. ] instead of ! [ -n .. ]."
                "-z" -> style (getId t) 2237 "Use [ -n .. ] instead of ! [ -z .. ]."
                _ -> return ()
        -- test ! -n x
        T_SimpleCommand _ _ [_, bang, op, _]
          | t `isCommand` "test" && getLiteralString bang == Just "!" ->
            case getLiteralString op of
                Just "-n" -> style (getId t) 2236 "Use -z instead of ! -n."
                Just "-z" -> style (getId t) 2236 "Use -n instead of ! -z."
                _ -> return ()
        -- ! test -z x
        T_Banged _ (T_Pipeline _ _
          [T_Redirecting _ _ s@(T_SimpleCommand _ _ [_, op, _])])
          | s `isCommand` "test" ->
            case getLiteralString op of
                Just "-n" -> style (getId t) 2237 "Use test -z .. instead of ! test -n .."
                Just "-z" -> style (getId t) 2237 "Use test -n .. instead of ! test -z .."
                _ -> return ()
        TC_Unary _ _ "!" (TC_Binary _ bracketStyle op _ _) ->
            maybeSuggestRewrite True bracketStyle (getId t) op
        T_Banged _ (T_Pipeline _ _
          [T_Redirecting _ _ (T_Condition _ _ _ (TC_Binary _ bracketStyle op _ _))]) ->
            maybeSuggestRewrite False bracketStyle (getId t) op
        _ -> return ()
  where
    inversionMap = Map.fromList [
        ("=",  "!="),
        ("==", "!="),
        ("!=", "="),
        ("-eq", "-ne"),
        ("-ne", "-eq"),
        ("-le", "-gt"),
        ("-gt", "-le"),
        ("-ge", "-lt"),
        ("-lt", "-ge")
      ]
    maybeSuggestRewrite bangInside bracketStyle id op = sequence_ $ do
        newOp <- Map.lookup op inversionMap
        let oldExpr = "a " ++ op ++ " b"
        let newExpr = "a " ++ newOp ++ " b"
        let bracket s = if bracketStyle == SingleBracket then "[ " ++ s ++ " ]" else "[[ " ++ s ++ " ]]"
        return $
            if bangInside
                then style id 2335 $ "Use " ++ newExpr ++ " instead of ! " ++ oldExpr ++ "."
                else style id 2335 $ "Use " ++ (bracket newExpr) ++ " instead of ! " ++ (bracket oldExpr) ++ "."


prop_checkRedirectionToCommand1 = verify checkRedirectionToCommand "ls > rm"
prop_checkRedirectionToCommand2 = verifyNot checkRedirectionToCommand "ls > 'rm'"
prop_checkRedirectionToCommand3 = verifyNot checkRedirectionToCommand "ls > myfile"
checkRedirectionToCommand _ t =
    case t of
        T_IoFile _ _ (T_NormalWord id [T_Literal _ str]) | str `elem` commonCommands
            && str /= "file" -> -- This would be confusing
                warn id 2238 "Redirecting to/from command name instead of file. Did you want pipes/xargs (or quote to ignore)?"
        _ -> return ()

prop_checkNullaryExpansionTest1 = verify checkNullaryExpansionTest "[[ $(a) ]]"
prop_checkNullaryExpansionTest2 = verify checkNullaryExpansionTest "[[ $a ]]"
prop_checkNullaryExpansionTest3 = verifyNot checkNullaryExpansionTest "[[ $a=1 ]]"
prop_checkNullaryExpansionTest4 = verifyNot checkNullaryExpansionTest "[[ -n $(a) ]]"
prop_checkNullaryExpansionTest5 = verify checkNullaryExpansionTest "[[ \"$a$b\" ]]"
prop_checkNullaryExpansionTest6 = verify checkNullaryExpansionTest "[[ `x` ]]"
checkNullaryExpansionTest params t =
    case t of
        TC_Nullary _ _ word ->
            case getWordParts word of
                [t] | isCommandSubstitution t ->
                    styleWithFix id 2243 "Prefer explicit -n to check for output (or run command without [/[[ to check for success)." fix

                -- If they're constant, you get SC2157 &co
                x | all (not . isConstant) x ->
                    styleWithFix id 2244 "Prefer explicit -n to check non-empty string (or use =/-ne to check boolean/integer)." fix
                _ -> return ()
            where
                id = getId word
                fix = fixWith [replaceStart id params 0 "-n "]
        _ -> return ()


prop_checkDollarQuoteParen1 = verify checkDollarQuoteParen "$\"(foo)\""
prop_checkDollarQuoteParen2 = verify checkDollarQuoteParen "$\"{foo}\""
prop_checkDollarQuoteParen3 = verifyNot checkDollarQuoteParen "\"$(foo)\""
prop_checkDollarQuoteParen4 = verifyNot checkDollarQuoteParen "$\"..\""
checkDollarQuoteParen params t =
    case t of
        T_DollarDoubleQuoted id ((T_Literal _ (c:_)):_) | c `elem` "({" ->
            warnWithFix id 2247 "Flip leading $ and \" if this should be a quoted substitution." (fix id)
        _ -> return ()
  where
    fix id = fixWith [replaceStart id params 2 "\"$"]

prop_checkTranslatedStringVariable1 = verify checkTranslatedStringVariable "foo_bar2=val; $\"foo_bar2\""
prop_checkTranslatedStringVariable2 = verifyNot checkTranslatedStringVariable "$\"foo_bar2\""
prop_checkTranslatedStringVariable3 = verifyNot checkTranslatedStringVariable "$\"..\""
prop_checkTranslatedStringVariable4 = verifyNot checkTranslatedStringVariable "var=val; $\"$var\""
prop_checkTranslatedStringVariable5 = verifyNot checkTranslatedStringVariable "foo=var; bar=val2; $\"foo bar\""
checkTranslatedStringVariable params (T_DollarDoubleQuoted id [T_Literal _ s])
  | all isVariableChar s
  && S.member s assignments
  = warnWithFix id 2256 "This translated string is the name of a variable. Flip leading $ and \" if this should be a quoted substitution." (fix id)
  where
    assignments = S.fromList [name | Assignment (_, _, name, _) <- variableFlow params, isVariableName name]
    fix id = fixWith [replaceStart id params 2 "\"$"]
checkTranslatedStringVariable _ _ = return ()

prop_checkDefaultCase1 = verify checkDefaultCase "case $1 in a) true ;; esac"
prop_checkDefaultCase2 = verify checkDefaultCase "case $1 in ?*?) true ;; *? ) true ;; esac"
prop_checkDefaultCase3 = verifyNot checkDefaultCase "case $1 in x|*) true ;; esac"
prop_checkDefaultCase4 = verifyNot checkDefaultCase "case $1 in **) true ;; esac"
checkDefaultCase _ t =
    case t of
        T_CaseExpression id _ list ->
            unless (any canMatchAny list) $
                info id 2249 "Consider adding a default *) case, even if it just exits with error."
        _ -> return ()
  where
    canMatchAny (_, list, _) = any canMatchAny' list
    -- hlint objects to 'pattern' as a variable name
    canMatchAny' pat = fromMaybe False $ do
        pg <- wordToExactPseudoGlob pat
        return $ pseudoGlobIsSuperSetof pg [PGMany]

prop_checkUselessBang1 = verify checkUselessBang "set -e; ! true; rest"
prop_checkUselessBang2 = verifyNot checkUselessBang "! true; rest"
prop_checkUselessBang3 = verify checkUselessBang "set -e; while true; do ! true; done"
prop_checkUselessBang4 = verifyNot checkUselessBang "set -e; if ! true; then true; fi"
prop_checkUselessBang5 = verifyNot checkUselessBang "set -e; ( ! true )"
prop_checkUselessBang6 = verify checkUselessBang "set -e; { ! true; }"
prop_checkUselessBang7 = verifyNot checkUselessBang "set -e; x() { ! [ x ]; }"
prop_checkUselessBang8 = verifyNot checkUselessBang "set -e; if { ! true; }; then true; fi"
prop_checkUselessBang9 = verifyNot checkUselessBang "set -e; while ! true; do true; done"
prop_checkUselessBang10 = verify checkUselessBang "set -e\nshellcheck disable=SC0000\n! true\nrest"
prop_checkUselessBangZsh = verify checkUselessBang "#!/bin/zsh\nset -e\n() { foo; ! true }"
prop_checkUselessBangZsh2 = verify checkUselessBang "#!/bin/zsh\nset -e\nf() { foo; ! true; }"
prop_checkUselessBangZshLone =
    verify checkUselessBang script
        && maybe False (all (isNothing . tcFix)) (runAndGetComments (runNodeAnalysis checkUselessBang) script)
  where
    script = "#!/bin/zsh\nset -e\n!\nprintf '%s\\n' continued\n"
prop_checkUselessBangZshLocal1 = verify checkUselessBang "#!/bin/zsh\nf() { setopt localoptions errexit; foo; ! true; bar; }"
prop_checkUselessBangZshLocal2 = verifyNot checkUselessBang "#!/bin/zsh\nf() { setopt localoptions errexit; }\n! true\nbar"
checkUselessBang params t =
    when (hasErrexit params || not (Map.null $ zshLocalOptionScopes params)) $
        mapM_ check (getNonReturningCommands t)
  where
    check t =
        case t of
            T_Banged id cmd | not $ isCondition (getPath (parentMap params) t), hasErrexitAt params t ->
                if shellType params == Zsh && isEmptyCommand cmd
                then info id 2251 "This lone ! skips errexit. Check its exit status if it matters."
                else addComment $ makeCommentWithFix InfoC id 2251
                        "This ! is not on a condition and skips errexit. Use `&& exit 1` instead, or make sure $? is checked."
                        (fixWith [replaceStart id params 1 "", replaceEnd (getId cmd) params 0 " && exit 1"])
            T_Annotation _ _ t -> check t
            _ -> return ()

    isEmptyCommand (T_Pipeline _ [] [T_Redirecting _ [] (T_SimpleCommand _ [] [])]) = True
    isEmptyCommand _ = False

    -- Get all the subcommands that aren't likely to be the return value
    getNonReturningCommands :: Token -> [Token]
    getNonReturningCommands t =
        case t of
            T_Script _ _ list -> dropLast list
            T_BraceGroup _ list -> if isFunctionBody t then dropLast list else list
            T_Subshell _ list -> dropLast list
            T_WhileExpression _ conds cmds -> dropLast conds ++ cmds
            T_UntilExpression _ conds cmds -> dropLast conds ++ cmds
            T_ForIn _ _ _ list -> list
            T_ForArithmetic _ _ _ _ list -> list
            T_Annotation _ _ t -> getNonReturningCommands t
            T_IfExpression _ conds elses ->
                concatMap (dropLast . fst) conds ++ concatMap snd conds ++ elses
            _ -> []

    -- In zsh, a ! at the end of a function skips errexit too
    isFunctionBody t =
        shellType params /= Zsh &&
            case getPath (parentMap params) t of
                _ NE.:| T_Function {}:_-> True
                _ -> False

    dropLast t =
        case t of
            [_] -> []
            x:rest -> x : dropLast rest
            _ -> []

prop_checkModifiedArithmeticInRedirection1 = verify checkModifiedArithmeticInRedirection "ls > $((i++))"
prop_checkModifiedArithmeticInRedirection2 = verify checkModifiedArithmeticInRedirection "cat < \"foo$((i++)).txt\""
prop_checkModifiedArithmeticInRedirection3 = verifyNot checkModifiedArithmeticInRedirection "while true; do true; done > $((i++))"
prop_checkModifiedArithmeticInRedirection4 = verify checkModifiedArithmeticInRedirection "cat <<< $((i++))"
prop_checkModifiedArithmeticInRedirection5 = verify checkModifiedArithmeticInRedirection "cat << foo\n$((i++))\nfoo\n"
prop_checkModifiedArithmeticInRedirection6 = verifyNot checkModifiedArithmeticInRedirection "#!/bin/dash\nls > $((i=i+1))"
prop_checkModifiedArithmeticInRedirection7 = verifyNot checkModifiedArithmeticInRedirection "#!/bin/busybox sh\ncat << foo\n$((i++))\nfoo\n"
checkModifiedArithmeticInRedirection params t = unless (shellType params == Dash || shellType params == BusyboxSh) $
    case t of
        T_Redirecting _ redirs (T_SimpleCommand _ _ (_:_)) -> mapM_ checkRedirs redirs
        _ -> return ()
  where
    checkRedirs t =
        case t of
            T_FdRedirect _ _ (T_IoFile _ _ word) ->
                mapM_ checkArithmetic $ getWordParts word
            T_FdRedirect _ _ (T_HereString _ word) ->
                mapM_ checkArithmetic $ getWordParts word
            T_FdRedirect _ _ (T_HereDoc _ _ _ _ list) ->
                mapM_ checkArithmetic list
            _ -> return ()
    checkArithmetic t =
        case t of
            T_DollarArithmetic _ x -> checkModifying x
            _ -> return ()
    checkModifying t =
        case t of
            TA_Sequence _ list -> mapM_ checkModifying list
            TA_Unary id s _ | s `elem` ["|++", "++|", "|--", "--|"] -> warnFor id
            TA_Assignment id _ _ _ -> warnFor id
            TA_Binary _ _ x y -> mapM_ checkModifying [x ,y]
            TA_Trinary _ x y z -> mapM_ checkModifying [x, y, z]
            _ -> return ()
    warnFor id =
        warn id 2257 "Arithmetic modifications in command redirections may be discarded. Do them separately."

prop_checkAliasUsedInSameParsingUnit1 = verifyTree checkAliasUsedInSameParsingUnit "alias x=y; x"
prop_checkAliasUsedInSameParsingUnit2 = verifyNotTree checkAliasUsedInSameParsingUnit "alias x=y\nx"
prop_checkAliasUsedInSameParsingUnit3 = verifyTree checkAliasUsedInSameParsingUnit "{ alias x=y\nx\n}"
prop_checkAliasUsedInSameParsingUnit4 = verifyNotTree checkAliasUsedInSameParsingUnit "alias x=y; 'x';"
prop_checkAliasUsedInSameParsingUnit5 = verifyNotTree checkAliasUsedInSameParsingUnit ":\n{\n#shellcheck disable=SC2262\nalias x=y\nx\n}"
prop_checkAliasUsedInSameParsingUnit6 = verifyNotTree checkAliasUsedInSameParsingUnit ":\n{\n#shellcheck disable=SC2262\nalias x=y\nalias x=z\nx\n}" -- Only consider the first instance
checkAliasUsedInSameParsingUnit :: Parameters -> Token -> [TokenComment]
checkAliasUsedInSameParsingUnit params root =
    let
        -- Get all root commands
        commands = concat $ getCommandSequences root
        -- Group them by whether they start on the same line where the previous one ended
        units = groupByLink followsOnLine commands
    in
        execWriter $ mapM_ checkUnit units
  where
    lineSpan t =
        let m = tokenPositions params in do
            (start, end) <- Map.lookup t m
            return $ (posLine start, posLine end)

    followsOnLine a b = fromMaybe False $ do
        (_, end) <- lineSpan (getId a)
        (start, _) <- lineSpan (getId b)
        return $ end == start

    checkUnit :: [Token] -> Writer [TokenComment] ()
    checkUnit unit = evalStateT (mapM_ (doAnalysis findCommands) unit) (Map.empty)

    findCommands :: Token -> StateT (Map.Map String Token) (Writer [TokenComment]) ()
    findCommands t = case t of
            T_SimpleCommand _ _ (cmd:args) ->
                case getUnquotedLiteral cmd of
                    Just "alias" ->
                        mapM_ addAlias args
                    Just name | '/' `notElem` name -> do
                        cmd <- gets (Map.lookup name)
                        case cmd of
                            Just alias ->
                                unless (isSourced params t || shouldIgnoreCode params 2262 alias) $ do
                                    warn (getId alias) 2262 "This alias can't be defined and used in the same parsing unit. Use a function instead."
                                    info (getId t) 2263 "Since they're in the same parsing unit, this command will not refer to the previously mentioned alias."
                            _ -> return ()
                    _ -> return ()
            _ -> return ()
    addAlias arg = do
        let (name, value) = break (== '=') $ getLiteralStringDef "-" arg
        when (isVariableName name && not (null value)) $
            modify (Map.insertWith (\new old -> old) name arg)

isSourced params t =
    let
        f (T_SourceCommand {}) = True
        f _ = False
    in
        any f $ getPath (parentMap params) t


-- Like groupBy, but compares pairs of adjacent elements, rather than against the first of the span
prop_groupByLink1 = groupByLink (\a b -> a+1 == b) [1,2,3,2,3,7,8,9] == [[1,2,3], [2,3], [7,8,9]]
prop_groupByLink2 = groupByLink (==) ([] :: [()]) == []
groupByLink :: (a -> a -> Bool) -> [a] -> [[a]]
groupByLink f list =
    case list of
        [] -> []
        (x:xs) -> foldr c n xs x []
  where
    c next rest current span =
        if f current next
        then rest next (current:span)
        else (reverse $ current:span) : rest next []
    n current span = [reverse (current:span)]


prop_checkBlatantRecursion1 = verify checkBlatantRecursion ":(){ :|:& };:"
prop_checkBlatantRecursion2 = verify checkBlatantRecursion "f() { f; }"
prop_checkBlatantRecursion3 = verifyNot checkBlatantRecursion "f() { command f; }"
prop_checkBlatantRecursion4 = verify checkBlatantRecursion "cd() { cd \"$lol/$1\" || exit; }"
prop_checkBlatantRecursion5 = verifyNot checkBlatantRecursion "cd() { [ -z \"$1\" ] || cd \"$1\"; }"
prop_checkBlatantRecursion6 = verifyNot checkBlatantRecursion "cd() { something; cd $1; }"
prop_checkBlatantRecursion7 = verifyNot checkBlatantRecursion "cd() { builtin cd $1; }"
checkBlatantRecursion :: Parameters -> Token -> Writer [TokenComment] ()
checkBlatantRecursion params t =
    case t of
        T_Function _ _ _ name body ->
            case getCommandSequences body of
                    [first : _] -> checkList name first
                    _ -> return ()
        _ -> return ()
  where
    checkList :: String -> Token -> Writer [TokenComment] ()
    checkList name t =
        case t of
            T_Backgrounded _ t -> checkList name t
            T_KshCoprocess _ t -> checkList name t
            T_AndIf _ lhs _ -> checkList name lhs
            T_OrIf _ lhs _ -> checkList name lhs
            T_Pipeline _ _ cmds -> mapM_ (checkCommand name) cmds
            _ -> return ()

    checkCommand :: String -> Token -> Writer [TokenComment] ()
    checkCommand name cmd = sequence_ $ do
        let (invokedM, t) = getCommandNameAndToken True cmd
        invoked <- invokedM
        guard $ name == invoked
        return $
            errWithFix (getId t) 2264
                ("This function unconditionally re-invokes itself. Missing 'command'?")
                (fixWith [replaceStart (getId t) params 0 $ "command "])


prop_checkBadTestAndOr1 = verify checkBadTestAndOr "[ x ] & [ y ]"
prop_checkBadTestAndOr2 = verify checkBadTestAndOr "test -e foo & [ y ]"
prop_checkBadTestAndOr3 = verify checkBadTestAndOr "[ x ] | [ y ]"
checkBadTestAndOr params t =
    case t of
        T_Pipeline _ seps cmds@(_:_:_) -> checkOrs seps cmds
        T_Backgrounded id cmd -> checkAnds id cmd
        _ -> return ()
  where
    checkOrs seps cmds =
        let maybeSeps = map Just seps
            commandWithSeps = zip3 (Nothing:maybeSeps) cmds (maybeSeps ++ [Nothing])
        in
            mapM_ checkTest commandWithSeps
    checkTest (before, cmd, after) =
        when (isTestCommand cmd) $ do
            checkPipe before
            checkPipe after

    checkPipe t =
        case t of
            Just (T_Pipe id "|") ->
                warnWithFix id 2266 "Use || for logical OR. Single | will pipe." $
                    fixWith [replaceEnd id params 0 "|"]
            _ -> return ()

    checkAnds id t =
        case t of
            T_AndIf _ _ rhs -> checkAnds id rhs
            T_OrIf _ _ rhs -> checkAnds id rhs
            T_Pipeline _ _ list | not (null list) -> checkAnds id (last list)
            cmd -> when (isTestCommand cmd) $
                errWithFix id 2265 "Use && for logical AND. Single & will background and return true." $
                    (fixWith [replaceEnd id params 0 "&"])


prop_checkComparisonWithLeadingX1 = verify checkComparisonWithLeadingX "[ x$foo = xlol ]"
prop_checkComparisonWithLeadingX2 = verify checkComparisonWithLeadingX "test x$foo = xlol"
prop_checkComparisonWithLeadingX3 = verifyNot checkComparisonWithLeadingX "[ $foo = xbar ]"
prop_checkComparisonWithLeadingX4 = verifyNot checkComparisonWithLeadingX "test $foo = xbar"
prop_checkComparisonWithLeadingX5 = verify checkComparisonWithLeadingX "[ \"x$foo\" = 'xlol' ]"
prop_checkComparisonWithLeadingX6 = verify checkComparisonWithLeadingX "[ x\"$foo\" = x'lol' ]"
prop_checkComparisonWithLeadingX7 = verify checkComparisonWithLeadingX "[ X$foo != Xbar ]"
checkComparisonWithLeadingX params t =
    case t of
        TC_Binary id typ op lhs rhs
            | op `elem` ["=", "==", "!="] ->
                check lhs rhs
        T_SimpleCommand _ _ [cmd, lhs, op, rhs]
            | getLiteralString cmd == Just "test" &&
              getLiteralString op `elem` [Just "=", Just "==", Just "!="] ->
                check lhs rhs
        _ -> return ()
  where
    msg = "Avoid x-prefix in comparisons as it no longer serves a purpose."
    check lhs rhs = sequence_ $ do
        l <- fixLeadingX lhs
        r <- fixLeadingX rhs
        return $ styleWithFix (getId lhs) 2268 msg $ fixWith [l, r]

    fixLeadingX token =
        case getWordParts token of
            T_Literal id (c:_):_ | toLower c == 'x' ->
                case token of
                    -- The side is a single, unquoted x or X, so we have to quote
                    T_NormalWord _ [T_Literal id [c]] ->
                        return $ replaceStart id params 1 "\"\""
                    -- Otherwise we can just delete it
                    _ -> return $ replaceStart id params 1 ""
            T_SingleQuoted id (c:rest):_ | toLower c == 'x' ->
                    -- Replace the single quote and the character x or X
                    return $ replaceStart id params 2 "'"
            _ -> Nothing


prop_checkAssignToSelf1 = verify checkAssignToSelf "x=$x"
prop_checkAssignToSelf2 = verify checkAssignToSelf "x=${x}"
prop_checkAssignToSelf3 = verify checkAssignToSelf "x=\"$x\""
prop_checkAssignToSelf4 = verifyNot checkAssignToSelf "x=$x mycmd"
prop_checkAssignToSelfZsh1 = verifyNot checkAssignToSelf "#!/bin/zsh\nx=(a b); x=\"$x\""
prop_checkAssignToSelfZsh2 = verify checkAssignToSelf "#!/bin/zsh\nx=a; x=\"$x\""
prop_checkAssignToSelfZsh3 = verify checkAssignToSelf "#!/bin/zsh\nx=(a b); x=$x"
checkAssignToSelf params t =
    case t of
        T_SimpleCommand _ vars [] -> mapM_ check vars
        _ -> return ()
  where
    -- zsh: x="$x" joins the elements of an array
    joinsZshArray name value = shellType params == Zsh &&
        case value of
            T_NormalWord _ [T_DoubleQuoted {}] -> not $ null [() | Assignment (_, _, n, DataArray _) <- variableFlow params, n == name]
            _ -> False
    check t =
        case t of
            T_Assignment id Assign name [] t | not (joinsZshArray name t) ->
                case getWordParts t of
                    [T_DollarBraced _ _ b] -> do
                        when (Just name == getLiteralString b) $
                            msg id
                    _ -> return ()
            _ -> return ()
    msg id = info id 2269 "This variable is assigned to itself, so the assignment does nothing."


prop_checkEqualsInCommand1a = verifyCodes checkEqualsInCommand [2277] "#!/bin/bash\n0='foo'"
prop_checkEqualsInCommand2a = verifyCodes checkEqualsInCommand [2278] "#!/bin/ksh \n$0='foo'"
prop_checkEqualsInCommand3a = verifyCodes checkEqualsInCommand [2279] "#!/bin/dash\n${0}='foo'"
prop_checkEqualsInCommand4a = verifyCodes checkEqualsInCommand [2280] "#!/bin/sh  \n0='foo'"

prop_checkEqualsInCommand1b = verifyCodes checkEqualsInCommand [2270] "1='foo'"
prop_checkEqualsInCommand2b = verifyCodes checkEqualsInCommand [2270] "${2}='foo'"

prop_checkEqualsInCommand1c = verifyCodes checkEqualsInCommand [2271] "var$((n+1))=value"
prop_checkEqualsInCommand2c = verifyCodes checkEqualsInCommand [2271] "var${x}=value"
prop_checkEqualsInCommand3c = verifyCodes checkEqualsInCommand [2271] "var$((cmd))x='foo'"
prop_checkEqualsInCommand4c = verifyCodes checkEqualsInCommand [2271] "$(cmd)='foo'"

prop_checkEqualsInCommand1d = verifyCodes checkEqualsInCommand [2273] "======="
prop_checkEqualsInCommand2d = verifyCodes checkEqualsInCommand [2274] "======= Here ======="
prop_checkEqualsInCommand3d = verifyCodes checkEqualsInCommand [2275] "foo\n=42"

prop_checkEqualsInCommand1e = verifyCodes checkEqualsInCommand [] "--foo=bar"
prop_checkEqualsInCommand2e = verifyCodes checkEqualsInCommand [] "$(cmd)'=foo'"
prop_checkEqualsInCommand3e = verifyCodes checkEqualsInCommand [2276] "var${x}/=value"
prop_checkEqualsInCommand4e = verifyCodes checkEqualsInCommand [2276] "${}=value"
prop_checkEqualsInCommand5e = verifyCodes checkEqualsInCommand [2276] "${#x}=value"

prop_checkEqualsInCommand1f = verifyCodes checkEqualsInCommand [2281] "$var=foo"
prop_checkEqualsInCommand2f = verifyCodes checkEqualsInCommand [2281] "$a=$b"
prop_checkEqualsInCommand3f = verifyCodes checkEqualsInCommand [2281] "${var}=foo"
prop_checkEqualsInCommand4f = verifyCodes checkEqualsInCommand [2281] "${var[42]}=foo"
prop_checkEqualsInCommand5f = verifyCodes checkEqualsInCommand [2281] "$var+=foo"

prop_checkEqualsInCommandZsh1 = verifyNot checkEqualsInCommand "#!/bin/zsh\nfoo | =grep -o bar"
prop_checkEqualsInCommandZsh2 = verify checkEqualsInCommand "#!/bin/zsh\n==grep foo"
prop_checkEqualsInCommandZsh3 = verify checkEqualsInCommand "#!/bin/bash\n=grep -o bar"
prop_checkEqualsInCommandZshDisabled = verify checkEqualsInCommand
    "#!/bin/zsh\nunsetopt EQUALS\n=grep -o bar"
prop_checkEqualsInCommand1g = verifyCodes checkEqualsInCommand [2282] "411toppm=true"

checkEqualsInCommand params originalToken =
    case originalToken of
        T_SimpleCommand _ _ (word:_) | not (isZshCommandPath word) -> check word
        _ -> return ()
  where
    -- zsh: =grep is the path of grep
    isZshCommandPath word = isNativeZsh params && not (unsetsZshEquals params) &&
        case getUnquotedLiteral word of
            Just ('=':c:rest) -> isAlpha c && '=' `notElem` rest
            _ -> False
    hasEquals t =
        case t of
            T_Literal _ s -> '=' `elem` s
            _ -> False

    check t@(T_NormalWord _ list) | any hasEquals list =
        case break hasEquals list of
            (leading, (eq:_)) -> msg t (stripSinglePlus leading) eq
            _ -> return ()
    check _ = return ()

    -- This is a workaround for the parser adding + and = as separate literals
    stripSinglePlus l =
        case reverse l of
            (T_Literal _ "+"):rest -> reverse rest
            _ -> l

    positionalAssignmentRe = mkRegex "^[0-9][0-9]?="
    positionalMsg id =
        err id 2270 "To assign positional parameters, use 'set -- first second ..' (or use [ ] to compare)."
    indirectionMsg id =
        err id 2271 "For indirection, use arrays, declare \"var$n=value\", or (for sh) read/eval."
    badComparisonMsg id =
        err id 2272 "Command name contains ==. For comparison, use [ \"$var\" = value ]."
    conflictMarkerMsg id =
        err id 2273 "Sequence of ===s found. Merge conflict or intended as a commented border?"
    borderMsg id =
        err id 2274 "Command name starts with ===. Intended as a commented border?"
    prefixMsg id =
        err id 2275 "Command name starts with =. Bad line break?"
    genericMsg id =
        err id 2276 "This is interpreted as a command name containing '='. Bad assignment or comparison?"
    assign0Msg id bashfix =
        case shellType params of
            Bash -> errWithFix id 2277 "Use BASH_ARGV0 to assign to $0 in bash (or use [ ] to compare)." bashfix
            Ksh -> err id 2278 "$0 can't be assigned in Ksh (but it does reflect the current function)."
            Dash -> err id 2279 "$0 can't be assigned in Dash. This becomes a command name."
            BusyboxSh -> err id 2279 "$0 can't be assigned in Busybox Ash. This becomes a command name."
            _ -> err id 2280 "$0 can't be assigned this way, and there is no portable alternative."
    leadingNumberMsg id =
        err id 2282 "Variable names can't start with numbers, so this is interpreted as a command."

    isExpansion t =
        case t of
            T_Arithmetic {} -> True
            _ -> isQuoteableExpansion t

    isConflictMarker cmd = fromMaybe False $ do
        str <- getUnquotedLiteral cmd
        guard $ all (== '=') str
        guard $ length str >= 4 && length str <= 12 -- Git uses 7 but who knows
        return True

    mayBeVariableName l = fromMaybe False $ do
        guard . not $ any isQuotes l
        guard . not $ any willBecomeMultipleArgs l
        str <- getLiteralStringExt (\_ -> Just "x") (T_NormalWord (Id 0) l)
        return $ isVariableName str

    isLeadingNumberVar s =
        case takeWhile (/= '=') s of
            lead@(x:_) -> isDigit x && all isVariableChar lead && not (all isDigit lead)
            [] -> False

    msg cmd leading (T_Literal litId s) = do
        -- There are many different cases, and the order of the branches matter.
        case leading of
            -- --foo=42
            [] | "-" `isPrefixOf` s -> -- There's SC2215 for these
                return ()

            -- ======Hello======
            [] | "=" `isPrefixOf` s ->
                case originalToken of
                    T_SimpleCommand _ [] [word] | isConflictMarker word ->
                        conflictMarkerMsg (getId originalToken)
                    _ | "===" `isPrefixOf` s -> borderMsg (getId originalToken)
                    _ -> prefixMsg (getId cmd)

            -- '$var==42'
            _ | "==" `isInfixOf` s ->
                badComparisonMsg (getId cmd)

            -- '${foo[x]}=42' and '$foo=42'
            [T_DollarBraced id braced l] | "=" `isPrefixOf` s -> do
                let variableStr = concat $ oversimplify l
                let variableReference = getBracedReference variableStr
                let variableModifier = getBracedModifier variableStr
                let isPlain = isVariableName variableStr
                let isPositional = all isDigit variableStr

                let isArray = variableReference /= ""
                                && "[" `isPrefixOf` variableModifier
                                && "]" `isSuffixOf` variableModifier

                case () of
                    -- '$foo=bar' should already have caused a parse-time SC1066
                    -- _ | not braced && isPlain ->
                    --    return ()

                    _ | variableStr == "" -> -- Don't try to fix ${}=foo
                        genericMsg (getId cmd)

                    -- '$#=42' or '${#var}=42'
                    _ | "#" `isPrefixOf` variableStr ->
                        genericMsg (getId cmd)

                    -- '${0}=42'
                    _ | variableStr == "0" ->
                        assign0Msg id $ fixWith [replaceToken id params "BASH_ARGV0"]

                    -- '$2=2'
                    _ | isPositional ->
                        positionalMsg id

                    _ | isArray || isPlain ->
                        errWithFix id 2281
                            ("Don't use " ++ (if braced then "${}" else "$") ++ " on the left side of assignments.") $
                                fixWith $
                                    if braced
                                      then [ replaceStart id params 2 "", replaceEnd id params 1 "" ]
                                      else [ replaceStart id params 1 "" ]

                    _ -> indirectionMsg id

            -- 2=42
            [] | s `matches` positionalAssignmentRe ->
                if "0=" `isPrefixOf` s
                then
                    assign0Msg litId $ fixWith [replaceStart litId params 1 "BASH_ARGV0"]
                else
                    positionalMsg litId

            -- 9foo=42
            [] | isLeadingNumberVar s ->
                leadingNumberMsg (getId cmd)

            -- var${foo}x=42
            (_:_) | mayBeVariableName leading && (all isVariableChar $ takeWhile (/= '=') s) ->
                indirectionMsg (getId cmd)

            _ -> genericMsg (getId cmd)


prop_checkSecondArgIsComparison1 = verify checkSecondArgIsComparison "foo = $bar"
prop_checkSecondArgIsComparison2 = verify checkSecondArgIsComparison "$foo = $bar"
prop_checkSecondArgIsComparison3 = verify checkSecondArgIsComparison "2f == $bar"
prop_checkSecondArgIsComparison4 = verify checkSecondArgIsComparison "'var' =$bar"
prop_checkSecondArgIsComparison5 = verify checkSecondArgIsComparison "foo ='$bar'"
prop_checkSecondArgIsComparison6 = verify checkSecondArgIsComparison "$foo =$bar"
prop_checkSecondArgIsComparison7 = verify checkSecondArgIsComparison "2f ==$bar"
prop_checkSecondArgIsComparison8 = verify checkSecondArgIsComparison "'var' =$bar"
prop_checkSecondArgIsComparison9 = verify checkSecondArgIsComparison "var += $(foo)"
prop_checkSecondArgIsComparison10 = verify checkSecondArgIsComparison "var +=$(foo)"
prop_checkSecondArgIsComparisonZsh1 = verifyNot checkSecondArgIsComparison "#!/bin/zsh\nprint =zsh; exec =true"
prop_checkSecondArgIsComparisonZsh2 = verify checkSecondArgIsComparison "#!/bin/zsh\nfoo =bar"
prop_checkSecondArgIsComparisonZsh3 = verify checkSecondArgIsComparison "#!/bin/zsh\nprint =$foo"
prop_checkSecondArgIsComparisonZsh4 = verify checkSecondArgIsComparison "#!/bin/bash\nprint =zsh"
prop_checkSecondArgIsComparisonZsh5 = verifyNot checkSecondArgIsComparison "#!/bin/zsh\n: =ls; command =ls; nice =ls"
prop_checkSecondArgIsComparisonZsh6 = verify checkSecondArgIsComparison "#!/bin/bash\n: =ls"
prop_checkSecondArgIsComparisonZsh7 = verifyNot checkSecondArgIsComparison "#!/bin/zsh\nprint =g++; command =clang++"
prop_checkSecondArgIsComparisonZsh8 = verify checkSecondArgIsComparison "#!/bin/zsh\nx =g++"
prop_checkSecondArgIsComparisonZsh9 = verifyNot checkSecondArgIsComparison "#!/bin/zsh\n/usr/bin/file =ls; ldd =zsh; vim =foo; whence =g++"
prop_checkSecondArgIsComparisonZsh10 = verify checkSecondArgIsComparison "#!/bin/zsh\n: =1"
prop_checkSecondArgIsComparisonZsh11 = verify checkSecondArgIsComparison "#!/bin/zsh\nPATH =/usr/bin"
prop_checkSecondArgIsComparisonZsh12 = verify checkSecondArgIsComparison "#!/bin/zsh\nvar =value"
checkSecondArgIsComparison params t =
    case t of
        T_SimpleCommand _ _ (lhs:arg:_) -> sequence_ $ do
            guard . not $ isZshPath lhs arg
            argString <- getLeadingUnquotedString arg
            case argString of
                '=':'=':'=':'=':_ -> Nothing -- Don't warn about `echo ======` and such
                '+':'=':_ ->
                        return $ err (headId t) 2285 $
                            "Remove spaces around += to assign (or quote '+=' if literal)."
                '=':'=':_ ->
                        return $ err (getId t) 2284 $
                            "Use [ x = y ] to compare values (or quote '==' if literal)."
                '=':_ ->
                        return $ err (headId arg) 2283 $
                            "Remove spaces around = to assign (or use [ ] to compare, or quote '=' if literal)."
                _ -> Nothing
        _ -> return ()
  where
    -- zsh: `print =ls` prints the path of ls
    isZshPath lhs arg = shellType params == Zsh && fromMaybe False (do
        cmd <- getUnquotedLiteral lhs
        '=':name <- getUnquotedLiteral arg
        return $ (not (isVariableName cmd) || cmd `elem` (commonCommands ++ zshPathTakers))
            && not (null name) && all (\c -> isAlphaNum c || c `elem` "._-+") name
            && not (all isDigit name))
    -- Commands often given a program's path, as in `ldd =zsh` or `sudo =ls`
    zshPathTakers = [":", "command", "env", "nice", "nohup", "nocorrect", "print", "builtin",
        "source", ".", "where", "whence", "which", "noglob", "sudo", "doas", "ldd", "otool",
        "objdump", "readelf", "nm", "strings", "stat", "readlink", "realpath", "less", "vi",
        "vim", "nvim", "emacs", "nano", "gdb", "lldb", "strace", "ltrace", "xxd", "hexdump",
        "md5sum", "sha1sum", "sha256sum", "shasum", "time"]
    -- We don't pinpoint exactly, but this helps cases like foo =$bar
    headId t =
        case t of
            T_NormalWord _ (x:_) -> getId x
            _ -> getId t


prop_checkCommandWithTrailingSymbol1 = verify checkCommandWithTrailingSymbol "/"
prop_checkCommandWithTrailingSymbol2 = verify checkCommandWithTrailingSymbol "/foo/ bar/baz"
prop_checkCommandWithTrailingSymbol3 = verify checkCommandWithTrailingSymbol "/"
prop_checkCommandWithTrailingSymbol4 = verifyNot checkCommandWithTrailingSymbol "/*"
prop_checkCommandWithTrailingSymbol5 = verifyNot checkCommandWithTrailingSymbol "$foo/$bar"
prop_checkCommandWithTrailingSymbol6 = verify checkCommandWithTrailingSymbol "foo, bar"
prop_checkCommandWithTrailingSymbol7 = verifyNot checkCommandWithTrailingSymbol ". foo.sh"
prop_checkCommandWithTrailingSymbol8 = verifyNot checkCommandWithTrailingSymbol ": foo"
prop_checkCommandWithTrailingSymbol9 = verifyNot checkCommandWithTrailingSymbol "/usr/bin/python[23] file.py"

checkCommandWithTrailingSymbol _ t =
    case t of
        T_SimpleCommand _ _ (cmd:_) ->
            let str = getLiteralStringDef "x" cmd
                last = lastOrDefault 'x' str
            in
                case str of
                    "." -> return ()  -- The . command
                    ":" -> return ()  -- The : command
                    " " -> return ()  -- Probably caught by SC1101
                    "//" -> return () -- Probably caught by SC1127
                    "" -> err (getId cmd) 2286 "This empty string is interpreted as a command name. Double check syntax (or use 'true' as a no-op)."
                    _ | last == '/' -> err (getId cmd) 2287 "This is interpreted as a command name ending with '/'. Double check syntax."
                    _ | last `elem` "\\.,([{<>}])#\"\'% " -> warn (getId cmd) 2288 ("This is interpreted as a command name ending with " ++ (format last) ++ ". Double check syntax.")
                    _ | '\t' `elem` str -> err (getId cmd) 2289 "This is interpreted as a command name containing a tab. Double check syntax."
                    _ | '\n' `elem` str -> err (getId cmd) 2289 "This is interpreted as a command name containing a linefeed. Double check syntax."
                    _ -> return ()
        _ -> return ()
  where
    format x =
        case x of
            ' ' -> "space"
            '\'' -> "apostrophe"
            '\"' -> "doublequote"
            x -> '\'' : x : "\'"


prop_checkRequireDoubleBracket1 = verifyTree checkRequireDoubleBracket "[ -x foo ]"
prop_checkRequireDoubleBracket2 = verifyTree checkRequireDoubleBracket "[ foo -o bar ]"
prop_checkRequireDoubleBracket3 = verifyNotTree checkRequireDoubleBracket "#!/bin/sh\n[ -x foo ]"
prop_checkRequireDoubleBracket4 = verifyNotTree checkRequireDoubleBracket "[[ -x foo ]]"
prop_checkRequireDoubleBracket5 = verifyTreeFix checkRequireDoubleBracket "[ -x foo ]" "[[ -x foo ]]"
prop_checkRequireDoubleBracket6 = verifyTreeFix checkRequireDoubleBracket "[ -x foo ]]" "[[ -x foo ]]"
checkRequireDoubleBracket params =
    if (shellType params) `elem` [Bash, Ksh, BusyboxSh]
    then nodeChecksToTreeCheck [check] params
    else const []
  where
    check _ t = case t of
        T_Condition id SingleBracket _ _ ->
            styleWithFix id 2292 "Prefer [[ ]] over [ ] for tests in Bash/Ksh/Busybox." (fixFor t)
        _ -> return ()

    fixFor t = fixWith $
        if isSimple t
        then
            replaceStart (getId t) params 0 "[" :
                -- Don't add another ] if it was (wrongly) closed with ]] already
                [ replaceEnd (getId t) params 0 "]" | not $ isClosedWithDouble t ]
        else []

    isClosedWithDouble t = case t of
        T_Condition _ _ DoubleBracket _ -> True
        _ -> False

    -- We don't tag operators like < and -o well enough to replace them,
    -- so just handle the simple cases.
    isSimple t = case t of
        T_Condition _ _ _ s -> isSimple s
        TC_Binary _ _ op _ _ -> not $ any (\x -> x `elem` op) "<>"
        TC_Unary {} -> True
        TC_Nullary {} -> True
        _ -> False


prop_checkRequireDoubleEquals1 = verifyTree checkRequireDoubleEquals "[[ \"$x\" = \"$y\" ]]"
prop_checkRequireDoubleEquals2 = verifyTree checkRequireDoubleEquals "[ \"$x\" = \"$y\" ]"
prop_checkRequireDoubleEquals3 = verifyNotTree checkRequireDoubleEquals "[[ \"$x\" == \"$y\" ]]"
prop_checkRequireDoubleEquals4 = verifyNotTree checkRequireDoubleEquals "#!/bin/sh\n[ \"$x\" = \"$y\" ]"
prop_checkRequireDoubleEquals5 = verifyNotTree checkRequireDoubleEquals "#!/bin/ksh\n[[ \"$x\" = \"$y\" ]]"
checkRequireDoubleEquals params =
    if shellType params == Bash
    then nodeChecksToTreeCheck [check] params
    else const []
  where
    check _ t = case t of
        TC_Binary id _ "=" _ _ ->
            style id 2338 "Prefer == over = for string comparisons in Bash tests."
        _ -> return ()


prop_checkUnquotedParameterExpansionPattern1 = verify checkUnquotedParameterExpansionPattern  "echo \"${var#$x}\""
prop_checkUnquotedParameterExpansionPattern2 = verify checkUnquotedParameterExpansionPattern  "echo \"${var%%$(x)}\""
prop_checkUnquotedParameterExpansionPattern3 = verifyNot checkUnquotedParameterExpansionPattern  "echo \"${var[#$x]}\""
prop_checkUnquotedParameterExpansionPattern4 = verifyNot checkUnquotedParameterExpansionPattern  "echo \"${var%\"$x\"}\""
prop_checkUnquotedParameterExpansionPattern5 = verifyNot checkUnquotedParameterExpansionPattern  "#!/bin/zsh\necho \"${var#$x}\""

-- In zsh, $x in a pattern is matched literally unless written ${~x}
checkUnquotedParameterExpansionPattern params _ | isNativeZsh params = return ()
checkUnquotedParameterExpansionPattern params x =
    case x of
        T_DollarBraced _ True word@(T_NormalWord _ (T_Literal _ s : rest@(_:_))) -> do
            let modifier = getBracedModifier $ concat $ oversimplify word
            when ("%" `isPrefixOf` modifier || "#" `isPrefixOf` modifier) $
                mapM_ check rest
        _ -> return ()
  where
    check t =
        case t of
            T_DollarBraced {} -> inform t
            T_DollarExpansion {} -> inform t
            T_Backticked {} -> inform t
            _ -> return ()

    inform t =
        infoWithFix (getId t) 2295
            "Expansions inside ${..} need to be quoted separately, otherwise they match as patterns." $
                surroundWith (getId t) params "\""


prop_checkArrayValueUsedAsIndex1 = verifyTree checkArrayValueUsedAsIndex  "for i in ${arr[@]}; do echo ${arr[i]}; done"
prop_checkArrayValueUsedAsIndex2 = verifyTree checkArrayValueUsedAsIndex  "for i in ${arr[@]}; do echo ${arr[$i]}; done"
prop_checkArrayValueUsedAsIndex3 = verifyTree checkArrayValueUsedAsIndex  "for i in ${arr[@]}; do echo $((arr[i])); done"
prop_checkArrayValueUsedAsIndex4 = verifyTree checkArrayValueUsedAsIndex  "for i in ${arr1[@]} ${arr2[@]}; do echo ${arr1[$i]}; done"
prop_checkArrayValueUsedAsIndex5 = verifyTree checkArrayValueUsedAsIndex  "for i in ${arr1[@]} ${arr2[@]}; do echo ${arr2[$i]}; done"
prop_checkArrayValueUsedAsIndex7 = verifyNotTree checkArrayValueUsedAsIndex  "for i in ${arr[@]}; do echo ${arr[K]}; done"
prop_checkArrayValueUsedAsIndex8 = verifyNotTree checkArrayValueUsedAsIndex  "for i in ${arr[@]}; do i=42; echo ${arr[i]}; done"
prop_checkArrayValueUsedAsIndex9 = verifyNotTree checkArrayValueUsedAsIndex  "for i in ${arr[@]}; do echo ${arr2[i]}; done"

checkArrayValueUsedAsIndex params _ =
    doVariableFlowAnalysis read write Map.empty (variableFlow params)
  where
    write loop@T_ForIn {}  _ name (DataString (SourceFrom words)) = do
        modify $ Map.insert name (loop, mapMaybe f words)
        return []
      where
        f x = do
            name <- getArrayName x
            return (x, name)

    write _ _ name _ = do
        modify $ Map.delete name
        return []

    read _ t name = do
        varMap <- get
        return $ fromMaybe [] $ do
            (loop, arrays) <- Map.lookup name varMap
            (arrayRef, arrayName) <- getArrayIfUsedAsIndex name t
            -- Is this one of the 'for' arrays?
            (loopWord, _) <- find ((==arrayName) . snd) arrays
            -- Are we still in this loop?
            let loopId = getId loop
            guard $ any (\t -> loopId == getId t) (getPath parents t)
            return [
                makeComment WarningC (getId loopWord) 2302 "This loops over values. To loop over keys, use \"${!array[@]}\".",
                makeComment WarningC (getId arrayRef) 2303 $ (e4m name) ++ " is an array value, not a key. Use directly or loop over keys instead."
                ]

    parents = parentMap params

    getArrayName :: Token -> Maybe String
    getArrayName t = do
        [T_DollarBraced _ _ l] <- return $ getWordParts t
        let str = concat $ oversimplify l
        guard $ getBracedModifier str == "[@]" && not ("!" `isPrefixOf` str)
        return $ getBracedReference str

    -- This is much uglier than it should be
    getArrayIfUsedAsIndex :: String -> Token -> Maybe (Token, String)
    getArrayIfUsedAsIndex name t =
        case t of
            T_DollarBraced _ _ list -> do
                let ref = getBracedReference $ concat $ oversimplify list
                guard $ ref == name
                -- We found a $name. Look up the chain to see if it's ${arr[$name]}
                list@T_NormalWord {} <- Map.lookup (getId t) parents
                (T_DollarBraced _ _ parentList) <- Map.lookup (getId list) parents
                (T_Literal _ head : index : T_Literal _ tail : _) <- return $ getWordParts parentList
                let str = concat $ oversimplify list
                let modifier = getBracedModifier str
                guard $ getId index == getId t
                guard $ "[${VAR}]" `isPrefixOf` modifier
                return (t, getBracedReference str)

            T_NormalWord wordId list -> do
                    -- We found just name. Check if it's part of ${something[name]}
                    parent@(T_DollarBraced _ _ parentList) <- Map.lookup wordId parents
                    let str = concat $ oversimplify t
                    let modifier = getBracedModifier str
                    guard $ ("[" ++ name ++ "]") `isPrefixOf` modifier
                    return (parent, getBracedReference str)

            TA_Variable indexId ref [] -> do
                -- We found arithmetic name. See if it's part of arithmetic arr[name]
                guard $ ref == name
                (TA_Sequence seqId [element]) <- Map.lookup indexId parents
                guard $ getId element == indexId
                parent@(TA_Variable arrayId arrayName [element]) <- Map.lookup seqId parents
                guard $ getId element == seqId
                return (parent, arrayName)

            _ -> Nothing

prop_checkSetESuppressed1  = verifyTree    checkSetESuppressed "set -e; f(){ :; }; x=$(f)"
prop_checkSetESuppressed2  = verifyNotTree checkSetESuppressed "f(){ :; }; x=$(f)"
prop_checkSetESuppressed3  = verifyNotTree checkSetESuppressed "set -e; f(){ :; }; x=$(set -e; f)"
prop_checkSetESuppressed4  = verifyTree    checkSetESuppressed "set -e; f(){ :; }; baz=$(set -e; f) || :"
prop_checkSetESuppressed5  = verifyNotTree checkSetESuppressed "set -e; f(){ :; }; baz=$(echo \"\") || :"
prop_checkSetESuppressed6  = verifyTree    checkSetESuppressed "set -e; f(){ :; }; f && echo"
prop_checkSetESuppressed7  = verifyTree    checkSetESuppressed "set -e; f(){ :; }; f || echo"
prop_checkSetESuppressed8  = verifyNotTree checkSetESuppressed "set -e; f(){ :; }; echo && f"
prop_checkSetESuppressed9  = verifyNotTree checkSetESuppressed "set -e; f(){ :; }; echo || f"
prop_checkSetESuppressed10 = verifyTree    checkSetESuppressed "set -e; f(){ :; }; ! f"
prop_checkSetESuppressed11 = verifyTree    checkSetESuppressed "set -e; f(){ :; }; if f; then :; fi"
prop_checkSetESuppressed12 = verifyTree    checkSetESuppressed "set -e; f(){ :; }; if set -e; f; then :; fi"
prop_checkSetESuppressed13 = verifyTree    checkSetESuppressed "set -e; f(){ :; }; while f; do :; done"
prop_checkSetESuppressed14 = verifyTree    checkSetESuppressed "set -e; f(){ :; }; while set -e; f; do :; done"
prop_checkSetESuppressed15 = verifyTree    checkSetESuppressed "set -e; f(){ :; }; until f; do :; done"
prop_checkSetESuppressed16 = verifyTree    checkSetESuppressed "set -e; f(){ :; }; until set -e; f; do :; done"
prop_checkSetESuppressed17 = verifyNotTree checkSetESuppressed "set -e; f(){ :; }; g(){ :; }; g f"
prop_checkSetESuppressed18 = verifyNotTree checkSetESuppressed "set -e; shopt -s inherit_errexit; f(){ :; }; x=$(f)"
prop_checkSetESuppressed19 = verifyNotTree checkSetESuppressed "set -e; set -o posix; f(){ :; }; x=$(f)"
prop_checkSetESuppressed20 = verifyTree    checkSetESuppressed "set -e; set -o pipefail; f(){ :; }; x=$(f)"
prop_checkSetESuppressed21 = verifyTree    checkSetESuppressed "set -e; set +o inherit_errexit; f(){ :; }; x=$(f)"
prop_checkSetESuppressed22 = verifyTree    checkSetESuppressed "set -e; set -o vi; f(){ :; }; x=$(f)"
prop_checkSetESuppressed23 = verifyTree    checkSetESuppressed "set -e; set -o noglob; f(){ :; }; x=$(f)"
prop_checkSetESuppressed24 = verifyNotTree checkSetESuppressed "set -e; shopt -s inherit_errexit; set -o pipefail; f(){ :; }; x=$(f)"
prop_checkSetESuppressed24B = verifyNotTree checkSetESuppressed "builtin set -e; builtin shopt -s inherit_errexit; builtin set -o pipefail; f(){ :; }; x=$(f)"
prop_checkSetESuppressed25 = verifyTree    checkSetESuppressed "set -e; shopt -u inherit_errexit; set -o pipefail; f(){ :; }; x=$(f)"
prop_checkSetESuppressed26 = verifyTree    checkSetESuppressed "set -e; set -euo pipefail; f(){ :; }; x=$(f)"
prop_checkSetESuppressed27 = verifyTree    checkSetESuppressed "builtin set -e; builtin set -euo pipefail; f(){ :; }; x=$(f)"
prop_checkSetESuppressedZsh1 = verifyTree checkSetESuppressed "#!/bin/zsh\nf() { :; }\ng() { emulate -L zsh -o err_exit; if f; then :; fi; }"
prop_checkSetESuppressedZsh2 = verifyNotTree checkSetESuppressed "#!/bin/zsh\nf() { :; }\ng() { emulate -L zsh -o err_exit; }\nif f; then :; fi"

checkSetESuppressed params t =
    if hasErrexit params || not (Map.null $ zshLocalOptionScopes params)
    then runNodeAnalysis checkNode params t
    else []
  where
    checkNode _ (T_SimpleCommand _ _ (cmd:_)) = when (isFunction cmd && hasErrexitAt params cmd) (checkCmd cmd)
    checkNode _ _ = return ()

    functions_ = functions t

    isFunction cmd = isJust $ do
        literalArg <- getUnquotedLiteral cmd
        Map.lookup literalArg functions_

    checkCmd cmd = go $ NE.toList $ getPath (parentMap params) cmd
      where
        go (child:parent:rest) = do
            case parent of
                T_Banged _ condition   | child `isIn` [condition] -> informConditional "a ! condition" cmd
                T_AndIf  _ condition _ | child `isIn` [condition] -> informConditional "an && condition" cmd
                T_OrIf   _ condition _ | child `isIn` [condition] -> informConditional "an || condition" cmd
                T_IfExpression    _ condition _ | child `isIn` concatMap fst condition -> informConditional "an 'if' condition" cmd
                T_UntilExpression _ condition _ | child `isIn` condition -> informConditional "an 'until' condition" cmd
                T_WhileExpression _ condition _ | child `isIn` condition -> informConditional "a 'while' condition" cmd
                T_DollarExpansion {} | not $ errExitEnabled parent -> informUninherited cmd
                T_Backticked      {} | not $ errExitEnabled parent -> informUninherited cmd
                _ -> return ()
            go (parent:rest)
        go _ = return ()

        informConditional condType t =
            info (getId t) 2310 (
                "This function is invoked in " ++ condType ++ " so set -e " ++
                "will be disabled. Invoke separately if failures should " ++
                "cause the script to exit.")
        informUninherited t =
            info (getId t) 2311 (
                "Bash implicitly disabled set -e for this function " ++
                "invocation because it's inside a command substitution. " ++
                "Add set -e; before it or enable inherit_errexit.")
        errExitEnabled t = hasInheritErrexit params || containsErrexit t
        isIn t cmds = getId t `elem` map getId cmds


prop_checkExtraMaskedReturns1  = verifyTree    checkExtraMaskedReturns "cat < <(ls)"
prop_checkExtraMaskedReturns2  = verifyTree    checkExtraMaskedReturns "read -ra arr <(ls)"
prop_checkExtraMaskedReturns3  = verifyTree    checkExtraMaskedReturns "ls >(cat)"
prop_checkExtraMaskedReturns4  = verifyTree    checkExtraMaskedReturns "false | true"
prop_checkExtraMaskedReturns5  = verifyNotTree checkExtraMaskedReturns "set -o pipefail; false | true"
prop_checkExtraMaskedReturns6  = verifyNotTree checkExtraMaskedReturns "false | true || true"
prop_checkExtraMaskedReturns7  = verifyTree    checkExtraMaskedReturns "true $(false)"
prop_checkExtraMaskedReturns8  = verifyTree    checkExtraMaskedReturns "x=$(false)$(true)"
prop_checkExtraMaskedReturns9  = verifyNotTree checkExtraMaskedReturns "x=$(false)true"
prop_checkExtraMaskedReturns10 = verifyTree    checkExtraMaskedReturns "x=`false``false`"
prop_checkExtraMaskedReturns11 = verifyTree    checkExtraMaskedReturns "x=\"$(false)$(true)\""
prop_checkExtraMaskedReturns12 = verifyTree    checkExtraMaskedReturns "x=\"$(false)\"\"$(true)\""
prop_checkExtraMaskedReturns13 = verifyTree    checkExtraMaskedReturns "true <<<$(false)"
prop_checkExtraMaskedReturns14 = verifyNotTree checkExtraMaskedReturns "echo asdf | false"
prop_checkExtraMaskedReturns15 = verifyNotTree checkExtraMaskedReturns "readonly x=$(false)"
prop_checkExtraMaskedReturns16 = verifyTree    checkExtraMaskedReturns "readarray -t files < <(ls)"
prop_checkExtraMaskedReturns17 = verifyNotTree checkExtraMaskedReturns "x=( $(false) false )"
prop_checkExtraMaskedReturns18 = verifyTree    checkExtraMaskedReturns "x=( $(false) $(false) )"
prop_checkExtraMaskedReturns19 = verifyNotTree checkExtraMaskedReturns "x=( $(false) [4]=false )"
prop_checkExtraMaskedReturns20 = verifyTree    checkExtraMaskedReturns "x=( $(false) [4]=$(false) )"
prop_checkExtraMaskedReturns21 = verifyTree    checkExtraMaskedReturns "cat << foo\n $(false)\nfoo"
prop_checkExtraMaskedReturns22 = verifyTree    checkExtraMaskedReturns "[[ $(false) ]]"
prop_checkExtraMaskedReturns23 = verifyNotTree checkExtraMaskedReturns "x=$(false) y=z"
prop_checkExtraMaskedReturns24 = verifyNotTree checkExtraMaskedReturns "x=$(( $(date +%s) ))"
prop_checkExtraMaskedReturns25 = verifyTree    checkExtraMaskedReturns "echo $(( $(date +%s) ))"
prop_checkExtraMaskedReturns26 = verifyNotTree checkExtraMaskedReturns "x=( $(false) )"
prop_checkExtraMaskedReturns27 = verifyTree    checkExtraMaskedReturns "x=$(false) false"
prop_checkExtraMaskedReturns28 = verifyTree    checkExtraMaskedReturns "x=$(false) y=$(false)"
prop_checkExtraMaskedReturns29 = verifyNotTree checkExtraMaskedReturns "false < <(set -e)"
prop_checkExtraMaskedReturns30 = verifyNotTree checkExtraMaskedReturns "false < <(shopt -s cdspell)"
prop_checkExtraMaskedReturns31 = verifyNotTree checkExtraMaskedReturns "false < <(dirname \"${BASH_SOURCE[0]}\")"
prop_checkExtraMaskedReturns32 = verifyNotTree checkExtraMaskedReturns "false < <(basename \"${BASH_SOURCE[0]}\")"
prop_checkExtraMaskedReturns33 = verifyNotTree checkExtraMaskedReturns "{ false || true; } | true"
prop_checkExtraMaskedReturns34 = verifyNotTree checkExtraMaskedReturns "{ false || :; } | true"
prop_checkExtraMaskedReturns35 = verifyTree checkExtraMaskedReturns "f() { local -r x=$(false); }"
prop_checkExtraMaskedReturns36 = verifyNotTree checkExtraMaskedReturns "time false"
prop_checkExtraMaskedReturns37 = verifyNotTree checkExtraMaskedReturns "time $(time false)"
prop_checkExtraMaskedReturns38 = verifyTree checkExtraMaskedReturns "x=$(time time time false) time $(time false)"
prop_checkExtraMaskedReturns39 = verifyNotTree checkExtraMaskedReturns "eval \"$(false || echo exit 42)\""
prop_checkExtraMaskedReturns40 = verifyNotTree checkExtraMaskedReturns "eval \"$(git rev-parse --parseopt -- \"$@\" || echo exit $?)\""
prop_checkExtraMaskedReturns41 = verifyTree checkExtraMaskedReturns "true \"$(false || cat)\""
prop_checkExtraMaskedReturnsZsh1 = verifyTree checkExtraMaskedReturns "#!/bin/zsh\nset +o pipefail\nmake | cat"
prop_checkExtraMaskedReturnsZsh2 = verifyNotTree checkExtraMaskedReturns "#!/bin/zsh\nsetopt PIPE_FAIL\nmake | cat"
prop_checkExtraMaskedReturnsZsh3 = verifyNotTree checkExtraMaskedReturns "#!/bin/zsh\nf() { setopt localoptions pipefail; make | cat; true; }"
prop_checkExtraMaskedReturnsZsh4 = verifyTree checkExtraMaskedReturns "#!/bin/zsh\nf() { setopt localoptions pipefail; }\nmake | cat"

checkExtraMaskedReturns params t =
    runNodeAnalysis findMaskingNodes params (removeTransparentCommands t)
  where
    findMaskingNodes _ (T_Arithmetic _ list) = findMaskedNodesInList [list]
    findMaskingNodes _ (T_Array _ list) = findMaskedNodesInList $ allButLastSimpleCommands list
    findMaskingNodes _ (T_Condition _ _ _ condition) = findMaskedNodesInList [condition]
    findMaskingNodes _ (T_DoubleQuoted _ list) = findMaskedNodesInList $ allButLastSimpleCommands list
    findMaskingNodes _ (T_HereDoc _ _ _ _ list) = findMaskedNodesInList list
    findMaskingNodes _ (T_HereString _ word) = findMaskedNodesInList [word]
    findMaskingNodes _ (T_NormalWord _ parts) = findMaskedNodesInList $ allButLastSimpleCommands parts
    findMaskingNodes _ pipeline@(T_Pipeline _ _ cmds)
        | not (zshCanSuppressOption params "pipefail" (hasPipefailAt params pipeline) pipeline) =
            findMaskedNodesInList $ allButLastSimpleCommands cmds
    findMaskingNodes _ (T_ProcSub _ _ list) = findMaskedNodesInList list
    findMaskingNodes _ (T_SimpleCommand _ assigns (_:args)) = findMaskedNodesInList $ assigns ++ args
    findMaskingNodes _ (T_SimpleCommand _ assigns []) = findMaskedNodesInList $ allButLastSimpleCommands assigns
    findMaskingNodes _ _ = return ()

    findMaskedNodesInList = mapM_ (doAnalysis findMaskedNodes)

    isMaskedNode t = not (isHarmlessCommand t || isCheckedElsewhere t || isMaskDeliberate t)
    findMaskedNodes t@(T_SimpleCommand _ _ (_:_)) = when (isMaskedNode t) $ inform t
    findMaskedNodes t@T_Condition {} = when (isMaskedNode t) $ inform t
    findMaskedNodes _ = return ()

    containsSimpleCommand t = isNothing $ doAnalysis go t
      where
        go t = case t of
            T_SimpleCommand {} -> fail ""
            _ -> return ()

    allButLastSimpleCommands cmds =
        if null simpleCommands then [] else init simpleCommands
      where
        simpleCommands = filter containsSimpleCommand cmds

    removeTransparentCommands t =
        doTransform go t
      where
        go cmd@(T_SimpleCommand id assigns (_:args)) | isTransparentCommand cmd
          = T_SimpleCommand id assigns args
        go t = t

    inform t = info (getId t) 2312 ("Consider invoking this command "
        ++ "separately to avoid masking its return value (or use '|| true' "
        ++ "to ignore).")

    isMaskDeliberate t = any isOrIf $ NE.init $ parents params t
      where
        isOrIf (T_OrIf _ _ (T_Pipeline _ _ [T_Redirecting _ _ cmd]))
            = getCommandBasename cmd `elem` [Just "true", Just ":", Just "echo"]
        isOrIf _ = False

    isCheckedElsewhere t = any isDeclaringCommand $ NE.tail $ parents params t
      where
        isDeclaringCommand t = fromMaybe False $ do
            cmd <- getCommand t
            basename <- getCommandBasename cmd
            return $
                case basename of
                    -- local -r x=$(false) is intentionally ignored for SC2155
                    "local" | "r" `elem` (map snd $ getAllFlags cmd) -> False
                    _ -> basename `elem` declaringCommands

    isHarmlessCommand t = fromMaybe False $ do
        basename <- getCommandBasename t
        return $ basename `elem` [
            "echo"
            ,"basename"
            ,"dirname"
            ,"printf"
            ,"set"
            ,"shopt"
            ]

    isTransparentCommand t = getCommandBasename t == Just "time"


-- hard error on negated command that is not last
prop_checkBatsTestDoesNotUseNegation1 = verify checkBatsTestDoesNotUseNegation "#!/usr/bin/env/bats\n@test \"name\" { ! true;  false; }"
prop_checkBatsTestDoesNotUseNegation2 = verify checkBatsTestDoesNotUseNegation "#!/usr/bin/env/bats\n@test \"name\" { ! [[ -e test ]]; false; }"
prop_checkBatsTestDoesNotUseNegation3 = verify checkBatsTestDoesNotUseNegation "#!/usr/bin/env/bats\n@test \"name\" { ! [ -e test ]; false; }"
-- acceptable formats:
--     using run
prop_checkBatsTestDoesNotUseNegation4 = verifyNot checkBatsTestDoesNotUseNegation "#!/usr/bin/env/bats\n@test \"name\" { run ! true; }"
--     using || false
prop_checkBatsTestDoesNotUseNegation5 = verifyNot checkBatsTestDoesNotUseNegation "#!/usr/bin/env/bats\n@test \"name\" { ! [[ -e test ]] || false; }"
prop_checkBatsTestDoesNotUseNegation6 = verifyNot checkBatsTestDoesNotUseNegation "#!/usr/bin/env/bats\n@test \"name\" { ! [ -e test ] || false; }"
-- only style warning when last command
prop_checkBatsTestDoesNotUseNegation7 = verifyCodes checkBatsTestDoesNotUseNegation [2314] "#!/usr/bin/env/bats\n@test \"name\" { ! true; }"
prop_checkBatsTestDoesNotUseNegation8 = verifyCodes checkBatsTestDoesNotUseNegation [2315] "#!/usr/bin/env/bats\n@test \"name\" { ! [[ -e test ]]; }"
prop_checkBatsTestDoesNotUseNegation9 = verifyCodes checkBatsTestDoesNotUseNegation [2315] "#!/usr/bin/env/bats\n@test \"name\" { ! [ -e test ]; }"

checkBatsTestDoesNotUseNegation params t =
    case t of
        T_BatsTest _ _ (T_BraceGroup _ commands) -> mapM_ (check commands) commands
        _ -> return ()
  where
    check commands t =
        case t of
            T_Banged id (T_Pipeline _ _ [T_Redirecting _ _ (T_Condition idCondition _ _ _)]) ->
                                if t `isLastOf` commands
                                then style id 2315 "In Bats, ! will not fail the test if it is not the last command anymore. Fold the `!` into the conditional!"
                                else err   id 2315 "In Bats, ! does not cause a test failure. Fold the `!` into the conditional!"

            T_Banged id cmd -> if t `isLastOf` commands
                                then styleWithFix id 2314 "In Bats, ! will not fail the test if it is not the last command anymore. Use `run ! ` (on Bats >= 1.5.0) instead."
                                                (fixWith [replaceStart id params 0 "run "])
                                else errWithFix   id 2314 "In Bats, ! does not cause a test failure. Use 'run ! ' (on Bats >= 1.5.0) instead."
                                                (fixWith [replaceStart id params 0 "run "])
            _ -> return ()
    isLastOf t commands =
        case commands of
            [x] -> x == t
            x:rest -> isLastOf t rest
            [] -> False


zshSignalTrapFunctions = S.fromList $ map ("TRAP" ++)
    ["EXIT", "ZERR", "DEBUG", "HUP", "INT", "QUIT", "ILL", "TRAP", "ABRT", "BUS",
     "FPE", "KILL", "USR1", "SEGV", "USR2", "PIPE", "ALRM", "TERM", "CHLD", "CONT",
     "STOP", "TSTP", "TTIN", "TTOU", "URG", "XCPU", "XFSZ", "VTALRM", "PROF", "WINCH", "IO", "SYS"]

prop_checkCommandIsUnreachable1 = verify checkCommandIsUnreachable "foo; bar; exit; baz"
prop_checkCommandIsUnreachable2 = verify checkCommandIsUnreachable "die() { exit; }; foo; bar; die; baz"
prop_checkCommandIsUnreachable3 = verifyNot checkCommandIsUnreachable "foo; bar || exit; baz"
prop_checkCommandIsUnreachable4 = verifyNot checkCommandIsUnreachable "f() { foo; };    # Maybe sourced"
prop_checkCommandIsUnreachable5 = verify checkCommandIsUnreachable "f() { foo; }; exit  # Not sourced"
prop_checkCommandIsUnreachable6 = verifyNot checkCommandIsUnreachable "f() { case x in *) : ;;& foo) return;; esac; echo x; }; f"
prop_checkCommandIsUnreachable7 = verify checkCommandIsUnreachable "f() { case x in *) return;; foo) return;; esac; echo x; }; f"
prop_checkCommandIsUnreachable8 = verify checkCommandIsUnreachable "f() { case x in foo) : ;;& *) return;; esac; echo x; }; f"
prop_checkCommandIsUnreachable9 = verifyNot checkCommandIsUnreachable "f() { case x in *) : ;;& foo) return;; bar) return;; esac; echo x; }; f"
prop_checkCommandIsUnreachable10 = verifyNot checkCommandIsUnreachable "f() { case x in *) : ;& foo) : ;;& bar) return;; esac; echo x; }; f"
prop_checkCommandIsUnreachable11 = verify checkCommandIsUnreachable "f() { case x in *) : ;& foo) return;; esac; echo x; }; f"
prop_checkCommandIsUnreachable12 = verifyNot checkCommandIsUnreachable "f() { case x in *) : ;;& foo) return;; *) :;; esac; echo x; }; f"
prop_checkCommandIsUnreachableZsh1 = verify checkCommandIsUnreachable "#!/bin/zsh\nfoo() { bar; }; exit"
prop_checkCommandIsUnreachableZsh2 = verifyNot checkCommandIsUnreachable "#!/bin/zsh\nfoo() { bar() { x; }; y; }; foo; exit"
prop_checkCommandIsUnreachableZshCaptureReturn = verifyNot checkCommandIsUnreachable
    "#!/bin/zsh\nf() { print \"${ return 7 }\"; print reached; }; f"
prop_checkCommandIsUnreachableZshNestedReturn = verifyNot checkCommandIsUnreachable
    "#!/bin/zsh\nf() { local outer=${| REPLY=${| return 7}}; print reached; }; f"
prop_checkCommandIsUnreachableZshCaptureExit = verify checkCommandIsUnreachable
    "#!/bin/zsh\nvalue=${ exit 7 }; print unreachable"
prop_checkCommandIsUnreachableZshOverride = verifyNot checkCommandIsUnreachable
    "#!/bin/zsh\ntail() { x; }; source lib.zsh; exit"
prop_checkCommandIsUnreachableZshSpec = verifyNot checkCommandIsUnreachable
    "#!/bin/zsh\n_foo() { x; }; _arguments '1:foo:_foo'; exit"
prop_checkCommandIsUnreachableZsh3 = verifyNot checkCommandIsUnreachable "#!/bin/zsh\nfoo() { bar; }; trap 'foo 1' INT; exit"
prop_checkCommandIsUnreachableZsh4 = verifyNot checkCommandIsUnreachable "#!/bin/zsh\nfoo() { bar; }; add-zsh-hook precmd foo; exit"
prop_checkCommandIsUnreachableZsh5 = verify checkCommandIsUnreachable "#!/bin/zsh\nfoo() { bar; }; foobar; my_foo; exit"
prop_checkCommandIsUnreachableZsh6 = verifyNot checkCommandIsUnreachable "#!/bin/zsh\nfunction $1_foo() { bar; }; TRAPINT() { x; }; precmd() { x; }; exit"
prop_checkCommandIsUnreachableZshLiteral = verify checkCommandIsUnreachable
    "#!/bin/zsh\nfoo() { bar; }; print 'foo was skipped'; exit"
prop_checkCommandIsUnreachableZshCommandName = verify checkCommandIsUnreachable
    "#!/bin/zsh\ntail() { x; }; print ready; exit"
checkCommandIsUnreachable params = \t ->
    case t of
        T_Pipeline {} -> sequence_ $ do
            cfga <- cfgAnalysis params
            state <- CF.getIncomingState cfga (getId t)
            guard . not $ CF.stateIsReachable state
            guard . not $ isSourced params t
            guard . not $ any (\t -> isUnreachable t || isUnreachableFunction t) $ NE.drop 1 $ getPath (parentMap params) t
            return $ info (getId t) 2317 "Command appears to be unreachable. Check usage (or ignore if invoked indirectly)."
        T_Function id _ _ _ _ ->
            when (isUnreachableFunction t
                    && (not . any isUnreachableFunction . NE.drop 1 $ getPath (parentMap params) t)
                    && (not $ isSourced params t)
                    && (not $ shellType params == Zsh && mayBeCalledInZsh t)) $
                info id 2329 "This function is never invoked. Check usage (or ignored if invoked indirectly)."
        _ -> return ()
  where
    -- zsh: a function inside another one stays after that has returned. Hooks,
    -- traps, widgets and completions call functions by their names, also in
    -- strings. Text that's only printed doesn't. A function that's named like a
    -- command takes its place in the files that are loaded here.
    mayBeCalledInZsh t =
        case t of
            T_Function _ _ _ name _ ->
                any isNesting (NE.drop 1 $ getPath (parentMap params) t)
                    || any (`elem` "$`{}[]*?~") name
                    || name `S.member` zshSignalTrapFunctions
                    || name `elem` zshHookFunctions
                    || name `elem` commonCommands && loadsFiles
                    || any (mentions name) literals
            _ -> False
    isNesting t =
        case t of
            T_Function {} -> True
            T_AnonymousFunction {} -> True
            _ -> False
    loadsFiles = not . null . execWriter . doAnalysis (tell . loads) $ rootNode params
    loads t =
        case t of
            T_SourceCommand {} -> [()]
            T_SimpleCommand {} | getCommandName t `elem` map Just ["source", ".", "autoload"] -> [()]
            _ -> []
    literals = execWriter . doAnalysis (tell . literalsIn) $ rootNode params
    literalsIn t =
        case t of
            T_Literal _ s | not (isPrinted t) -> [s]
            T_SingleQuoted _ s | not (isPrinted t) -> [s]
            T_DollarSingleQuoted _ s | not (isPrinted t) -> [s]
            _ -> []
    isPrinted t = fromMaybe False $ do
        cmd <- getClosestCommand (parentMap params) t
        name <- getCommandName cmd
        return $ name `elem` ["echo", "print", "printf"]
    -- Is the name in the string, and not just a part of another name?
    mentions name str = or [startsName rest | (previous, rest) <- zip ('\0' : str) (tails str), not $ isVariableChar previous]
      where
        startsName rest = maybe False (not . any isVariableChar . take 1) $ stripPrefix name rest
    isUnreachableFunction :: Token -> Bool
    isUnreachableFunction f =
        case f of
            T_Function id _ _ _ t -> isUnreachable t
            _ -> False
    isUnreachable t = fromMaybe False $ do
        cfga <- cfgAnalysis params
        state <- CF.getIncomingState cfga (getId t)
        return . not $ CF.stateIsReachable state


prop_checkOverwrittenExitCode1 = verify checkOverwrittenExitCode "x; [ $? -eq 1 ] || [ $? -eq 2 ]"
prop_checkOverwrittenExitCode2 = verifyNot checkOverwrittenExitCode "x; [ $? -eq 1 ]"
prop_checkOverwrittenExitCode3 = verify checkOverwrittenExitCode "x; echo \"Exit is $?\"; [ $? -eq 0 ]"
prop_checkOverwrittenExitCode4 = verifyNot checkOverwrittenExitCode "x; [ $? -eq 0 ] && echo Success"
prop_checkOverwrittenExitCode5 = verify checkOverwrittenExitCode "x; if [ $? -eq 0 ]; then var=$?; fi"
prop_checkOverwrittenExitCode5a = verify checkOverwrittenExitCode "x; if [ $? -eq 0 ]; then exit $?; fi"
prop_checkOverwrittenExitCode6 = verify checkOverwrittenExitCode "x; [ $? -gt 0 ] && fail=$?"
prop_checkOverwrittenExitCode6a = verify checkOverwrittenExitCode "x; [ $? -eq 0 ] && exit $?"
prop_checkOverwrittenExitCode7 = verifyNot checkOverwrittenExitCode "[ 1 -eq 2 ]; status=$?"
prop_checkOverwrittenExitCode8 = verifyNot checkOverwrittenExitCode "[ 1 -eq 2 ]; exit $?"
prop_checkOverwrittenExitCode9  = verifyNot checkOverwrittenExitCode "[[ -e \"./lockfile\" ]] || retval=$?"
prop_checkOverwrittenExitCode10 = verifyNot checkOverwrittenExitCode "[ -e \"./lockfile\" ] || retval=$?"
prop_checkOverwrittenExitCode11 = verifyNot checkOverwrittenExitCode "[ 1 -eq 2 ] && status=$?"
prop_checkOverwrittenExitCode12 = verify checkOverwrittenExitCode "x; printf '%d' $?; [ $? -eq 0 ]"
prop_checkOverwrittenExitCode13 = verifyNot checkOverwrittenExitCode "read -r x; [ $? -eq 0 ]"
prop_checkOverwrittenExitCode14 = verifyNot checkOverwrittenExitCode "x; echo $! > pid; [ $? -eq 0 ]"
prop_checkOverwrittenExitCode15 = verifyNot checkOverwrittenExitCode "x; printf \"%s\" \"$passwd\" >> /etc/passwd; [ $? -gt 0 ]"
prop_checkOverwrittenExitCode16 = verifyNot checkOverwrittenExitCode "x & echo $! > /var/something/pid; [ $? -eq 0 ] || ..."
prop_checkOverwrittenExitCodeZsh1 = verifyCodes checkOverwrittenExitCode [2320] "#!/bin/zsh\nx; builtin printf '%d' $?; [ $? -eq 0 ]"
prop_checkOverwrittenExitCodeZsh2 = verifyNot checkOverwrittenExitCode "#!/bin/zsh\nx; command printf '%d' $? > log; [ $? -eq 0 ]"
checkOverwrittenExitCode params t =
    case t of
        T_DollarBraced id _ val | getLiteralString val == Just "?" -> check id
        _ -> return ()
  where
    check id = sequence_ $ do
        cfga <- cfgAnalysis params
        state <- CF.getIncomingState cfga id
        let exitCodeIds = CF.exitCodes state
        guard . not $ S.null exitCodeIds

        let idToToken = idMap params
        exitCodeTokens <- traverse (\k -> Map.lookup k idToToken) $ S.toList exitCodeIds
        let inAssignment = isInAssignment id
            condHasDollarQ = conditionContainsDollarQuestion id exitCodeIds
            suppress = inAssignment && not condHasDollarQ
        return $ do
            when (all isCondition exitCodeTokens
                  && not (usedUnconditionally cfga t exitCodeIds)
                  && not suppress) $
                warn id 2319 "This $? refers to a condition, not a command. Assign to a variable to avoid it being overwritten."
            when (all isPrinting exitCodeTokens
                  && not suppress) $
                warn id 2320 "This $? refers to echo/printf, not a previous command. Assign to variable to avoid it being overwritten."

    isCondition t =
        case t of
            T_Condition {} -> True
            T_SimpleCommand {} -> getCommandName t == Just "test"
            _ -> False

    -- If we don't do anything based on the condition, assume we wanted the condition itself
    -- This helps differentiate `x; [ $? -gt 0 ] && exit $?` vs `[ cond ]; exit $?`
    usedUnconditionally cfga t testIds =
        all (\c -> CF.doesPostDominate cfga (getId t) c) testIds

    isPrinting t =
        if hasRedirection t == Just True
        then
            -- If the command writes somewhere, that's probably what the user wanted to check
            False
        else
            case getCommandBasename t of
                Just "echo" -> True
                Just "printf" -> True
                _ -> False

    hasRedirection :: Token -> Maybe Bool
    hasRedirection simpleCmd = do
        -- The CFG annotates exit statuses with their SimpleCommand, so we have to look up the surrounding Redircting:
        T_Redirecting _ list _ <- getClosestCommand (parentMap params) simpleCmd
        return . not . null $ list

    isInAssignment tokenId =
        let token = Map.lookup tokenId (idMap params)
        in maybe False (\tok -> any isAssignmentToken $ getPath (parentMap params) tok) token
      where
        isAssignmentToken (T_Assignment _ _ _ _ _) = True
        isAssignmentToken _ = False

    conditionContainsDollarQuestion tokenId exitIds =
        let tree = parentMap params
            tokenMap = idMap params
            condTokens = mapMaybe (`Map.lookup` tokenMap) (S.toList exitIds)
            dollarQTokens = [(tid, tok) | (tid, tok) <- Map.toList tokenMap,
                                           tid /= tokenId,
                                           isDollarQ tok]
            isDollarQ (T_DollarBraced _ _ val) = getLiteralString val == Just "?"
            isDollarQ _ = False
        in any (\(_, dqToken) ->
            any (\cond -> isParentOf tree cond dqToken) condTokens
          ) dollarQTokens


prop_checkUnnecessaryArithmeticExpansionIndex1 = verify checkUnnecessaryArithmeticExpansionIndex "a[$((1+1))]=n"
prop_checkUnnecessaryArithmeticExpansionIndex2 = verifyNot checkUnnecessaryArithmeticExpansionIndex "a[1+1]=n"
prop_checkUnnecessaryArithmeticExpansionIndex3 = verifyNot checkUnnecessaryArithmeticExpansionIndex "a[$(echo $((1+1)))]=n"
prop_checkUnnecessaryArithmeticExpansionIndex4 = verifyNot checkUnnecessaryArithmeticExpansionIndex "declare -A a; a[$((1+1))]=val"
checkUnnecessaryArithmeticExpansionIndex params t =
    case t of
        T_Assignment _ mode var [TA_Sequence _ [ TA_Expansion _ [expansion@(T_DollarArithmetic id _)]]] val ->
            styleWithFix id 2321 "Array indices are already arithmetic contexts. Prefer removing the $(( and ))." $ fix id
        _ -> return ()

  where
    fix id =
        fixWith [
            replaceStart id params 3 "", -- Remove "$(("
            replaceEnd id params 2 ""    -- Remove "))"
        ]


prop_checkUnnecessaryParens1 = verify checkUnnecessaryParens "echo $(( ((1+1)) ))"
prop_checkUnnecessaryParens2 = verify checkUnnecessaryParens "x[((1+1))+1]=1"
prop_checkUnnecessaryParens3 = verify checkUnnecessaryParens "x[(1+1)]=1"
prop_checkUnnecessaryParens4 = verify checkUnnecessaryParens "$(( (x) ))"
prop_checkUnnecessaryParens5 = verify checkUnnecessaryParens "(( (x) ))"
prop_checkUnnecessaryParens6 = verifyNot checkUnnecessaryParens "x[(1+1)+1]=1"
prop_checkUnnecessaryParens7 = verifyNot checkUnnecessaryParens "(( (1*1)+1 ))"
prop_checkUnnecessaryParens8 = verifyNot checkUnnecessaryParens "(( (1)+1 ))"
checkUnnecessaryParens params t =
    case t of
        T_DollarArithmetic _ t -> checkLeading "$(( (x) )) is the same as $(( x ))" t
        T_ForArithmetic _ x y z _ -> mapM_ (checkLeading "for (((x); (y); (z))) is the same as for ((x; y; z))")  [x,y,z]
        T_Assignment _ _ _ [t] _ -> checkLeading "a[(x)] is the same as a[x]" t
        T_Arithmetic _ t -> checkLeading "(( (x) )) is the same as (( x ))" t
        TA_Parenthesis _ (TA_Sequence _ [ TA_Parenthesis id _ ]) ->
            styleWithFix id 2322 "In arithmetic contexts, ((x)) is the same as (x). Prefer only one layer of parentheses." $ fix id
        _ -> return ()
  where

    checkLeading str t =
        case t of
            TA_Sequence _ [TA_Parenthesis id _ ] -> styleWithFix id 2323 (str ++ ". Prefer not wrapping in additional parentheses.") $ fix id
            _ -> return ()

    fix id =
        fixWith [
            replaceStart id params 1 "", -- Remove "("
            replaceEnd id params 1 ""    -- Remove ")"
        ]


prop_checkPlusEqualsNumber1 = verify checkPlusEqualsNumber "x+=1"
prop_checkPlusEqualsNumber2 = verify checkPlusEqualsNumber "x+=42"
prop_checkPlusEqualsNumber3 = verifyNot checkPlusEqualsNumber "(( x += 1 ))"
prop_checkPlusEqualsNumber4 = verifyNot checkPlusEqualsNumber "declare -i x=0; x+=1"
prop_checkPlusEqualsNumber5 = verifyNot checkPlusEqualsNumber "x+='1'"
prop_checkPlusEqualsNumber6 = verifyNot checkPlusEqualsNumber "n=foo; x+=n"
prop_checkPlusEqualsNumber7 = verify checkPlusEqualsNumber "n=4; x+=n"
prop_checkPlusEqualsNumber8 = verify checkPlusEqualsNumber "n=4; x+=$n"
prop_checkPlusEqualsNumber9 = verifyNot checkPlusEqualsNumber "declare -ia var; var[x]+=1"
prop_checkPlusEqualsNumber10 = verifyNot checkPlusEqualsNumber "#!/bin/zsh\nlocal -a m=(); m+=1"
prop_checkPlusEqualsNumber11 = verify checkPlusEqualsNumber "#!/bin/zsh\nlocal m=0; m+=1"
prop_checkPlusEqualsNumber12 = verifyNot checkPlusEqualsNumber "#!/bin/zsh\nCURSOR+=1"
prop_checkPlusEqualsNumber13 = verify checkPlusEqualsNumber "#!/bin/bash\nCURSOR+=1"
prop_checkPlusEqualsNumber14 = verify checkPlusEqualsNumber "#!/bin/zsh\nTMOUT=600\nTMOUT+=300"
prop_checkPlusEqualsNumberZsh15 = verifyNot checkPlusEqualsNumber "#!/bin/zsh\nbuiltin integer n=0; n+=1"
prop_checkPlusEqualsNumberZsh16 = verify checkPlusEqualsNumber "#!/bin/zsh\ncommand integer n=0; n+=1"
prop_checkPlusEqualsNumberZsh17 = verifyNot checkPlusEqualsNumber "#!/bin/zsh\nf() { local keys; keys+=4; local s=%b n=3; s+=$n; }"
prop_checkPlusEqualsNumberZsh18 = verify checkPlusEqualsNumber "#!/bin/zsh\nf() { local i=0; i+=4; }"
prop_checkPlusEqualsNumberZsh19 = verifyNot checkPlusEqualsNumber "#!/bin/zsh\nf() { local keys; if foo; then keys+=3; fi; keys+=4; }"
prop_checkPlusEqualsNumberZsh20 = verify checkPlusEqualsNumber "#!/bin/zsh\nf() { local -i n=3; local s=0; s+=$n; }"
prop_checkPlusEqualsNumberZshRuntimeCounter = verify checkPlusEqualsNumber
    "#!/bin/zsh\ncount=$(get_count); count+=1"
prop_checkPlusEqualsNumberZshMixedRhs = verifyNot checkPlusEqualsNumber
    "#!/bin/zsh\nstyle=1; ret=2; ret=%b; style+=$ret"
prop_checkPlusEqualsNumberZshSigned = verify checkPlusEqualsNumber
    "#!/bin/zsh\ncount=-1; count+=1"
prop_checkPlusEqualsNumberZshScalarRhs = verify checkPlusEqualsNumber
    "#!/bin/zsh\ncount=0; n=2; count+=$n"
checkPlusEqualsNumber params = \t ->
    case t of
        T_Assignment id Append var _ word -> sequence_ $ do
            cfga <- cfgAnalysis params
            state <- CF.getIncomingState cfga id
            guard $ isNumber state word
            guard . not $ fromMaybe False $ CF.variableMayBeDeclaredInteger state var
            -- In zsh, array+=1 appends an element, as intended
            guard . not $ shellType params == Zsh && fromMaybe False (CF.variableMayBeArray state var)
            -- zsh's integer parameters, like CURSOR in a widget, add numbers
            guard . not $ shellType params == Zsh && var `elem` zshIntegerParameters
            -- zsh: to add a digit to a string is intended. A variable is taken for
            -- one if this script declares it or sets it to text, and never to
            -- a number or to the output of a command.
            guard $ shellType params /= Zsh || Map.findWithDefault True var mayBeNumber && isZshNumber state word
            -- Recommend "typeset" because ksh does not have "declare".
            return $ warn id 2324 "var+=1 will append, not increment. Use (( var += 1 )), typeset -i var, or quote number to silence."
        _ -> return ()

  where
    mayBeNumber = Map.fromListWith (||)
        [(name, startsAsNumber t) | Assignment (_, t, name, _) <- variableFlow params, not (isAppend t)]
    onlyNumbers = Map.fromListWith (&&)
        [(name, isSetToNumber t) | Assignment (_, t, name, _) <- variableFlow params, not (isAppend t)]
    isZshNumber state word =
        case word of
            T_NormalWord _ [part] | Just str <- getUnmodifiedParameterExpansion part ->
                fromMaybe False (CF.variableMayBeDeclaredInteger state str) || Map.findWithDefault False str onlyNumbers
            _ -> True
    isAppend t = case t of
        T_Assignment _ Append _ _ _ -> True
        _ -> False
    startsAsNumber t =
        isSetToNumber t || case t of
            T_Assignment _ Assign _ [] value ->
                case getWordParts value of
                    [T_DollarExpansion {}] -> True
                    [T_Backticked {}] -> True
                    _ -> False
            _ -> False
    isSetToNumber (T_Assignment _ Assign _ [] value) =
        case getWordParts value of
            [T_DollarArithmetic {}] -> True
            _ -> maybe False isNumberText $ getLiteralString value
    isSetToNumber _ = False
    isNumberText s =
        case s of
            c:rest | c `elem` "+-" -> not (null rest) && all isDigit rest
            _ -> not (null s) && all isDigit s

    isNumber state word =
        let
            unquotedLiteral = getUnquotedLiteral word
            isEmpty = unquotedLiteral == Just ""
            isUnquotedNumber = not isEmpty && maybe False (all isDigit) unquotedLiteral
            isNumericalVariableName = fromMaybe False $ do
                str <- unquotedLiteral
                CF.variableMayBeAssignedInteger state str
            isNumericalVariableExpansion =
                case word of
                    T_NormalWord _ [part] -> fromMaybe False $ do
                        str <- getUnmodifiedParameterExpansion part
                        CF.variableMayBeAssignedInteger state str
                    _ -> False
        in
            isUnquotedNumber || isNumericalVariableName || isNumericalVariableExpansion



prop_checkExpansionWithRedirection1 = verify checkExpansionWithRedirection "var=$(foo > bar)"
prop_checkExpansionWithRedirection2 = verify checkExpansionWithRedirection "var=`foo 1> bar`"
prop_checkExpansionWithRedirection3 = verify checkExpansionWithRedirection "var=${ foo >> bar; }"
prop_checkExpansionWithRedirection4 = verify checkExpansionWithRedirection "var=$(foo | bar > baz)"
prop_checkExpansionWithRedirection5 = verifyNot checkExpansionWithRedirection "stderr=$(foo 2>&1 > /dev/null)"
prop_checkExpansionWithRedirection6 = verifyNot checkExpansionWithRedirection "var=$(foo; bar > baz)"
prop_checkExpansionWithRedirection7 = verifyNot checkExpansionWithRedirection "var=$(foo > bar; baz)"
prop_checkExpansionWithRedirection8 = verifyNot checkExpansionWithRedirection "var=$(cat <&3)"
prop_checkExpansionWithRedirectionZsh1 = verifyNot checkExpansionWithRedirection "#!/bin/zsh\nif $(git status > /dev/null); then foo; fi"
prop_checkExpansionWithRedirectionZsh2 = verify checkExpansionWithRedirection "#!/bin/zsh\nfoo $(git status > /dev/null)"
prop_checkExpansionWithRedirectionZsh3 = verify checkExpansionWithRedirection "#!/bin/bash\nif $(git status > /dev/null); then foo; fi"
checkExpansionWithRedirection params t =
    case t of
        T_DollarExpansion id [cmd] -> unless isZshTest $ check id cmd
        T_Backticked id [cmd] -> unless isZshTest $ check id cmd
        T_DollarBraceCommandExpansion id _ [cmd] -> check id cmd
        _ -> return ()
  where
    -- zsh: `if $(cmd > /dev/null); then` uses the status. SC2091 is for that.
    isZshTest = shellType params == Zsh &&
        case NE.toList $ getPath (parentMap params) t of
            _ : word@(T_NormalWord _ [_]) : T_SimpleCommand _ _ [cmd] : _ -> getId word == getId cmd
            _ -> False
    check id pipe =
        case pipe of
            (T_Pipeline _ _ t@(_:_)) -> checkCmd id (last t)
            _ -> return ()

    checkCmd captureId (T_Redirecting _ redirs _) = foldr (walk captureId) (return ()) redirs
    checkCmd _ _ = return ()

    walk captureId t acc =
        case t of
            T_FdRedirect _ _ (T_IoDuplicate _ _ "1") -> return ()
            T_FdRedirect id "1" (T_IoDuplicate _ _ _) -> return ()
            T_FdRedirect id "" (T_IoDuplicate _ op _) | op `elem` [T_GREATAND (Id 0), T_Greater (Id 0)] -> emit id captureId True
            T_FdRedirect id str (T_IoFile _ op file) | str `elem` ["", "1"] && op `elem` [ T_DGREAT (Id 0), T_Greater (Id 0) ]  ->
                emit id captureId $ getLiteralString file /= Just "/dev/null"
            _ -> acc

    emit redirectId captureId suggestTee = do
        warn captureId 2327 "This command substitution will be empty because the command's output gets redirected away."
        err redirectId 2328 $ "This redirection takes output away from the command substitution" ++ if suggestTee then " (use tee to duplicate)." else "."


prop_checkUnaryTestA1 = verify checkUnaryTestA "[ -a foo ]"
prop_checkUnaryTestA2 = verify checkUnaryTestA "[ ! -a foo ]"
prop_checkUnaryTestA3 = verifyNot checkUnaryTestA "[ foo -a bar ]"
checkUnaryTestA params t =
    case t of
        TC_Unary id _ "-a" _ ->
            styleWithFix id 2331 "For file existence, prefer standard -e over legacy -a." $
                fixWith [replaceStart id params 2 "-e"]
        _ -> return ()


-- zsherlock's own zsh checks. They use SC4001 and up, a range ShellCheck does not use,
-- and are documented in doc/checks/ in zsherlock's repository.

prop_checkZshCaseItemSubshell1 = verify checkZshCaseItemSubshell "#!/bin/zsh\ncase $1 in\n  (a)\n    print one\n    ;\n\n  (b)\n    print two;;\nesac"
prop_checkZshCaseItemSubshell2 = verify checkZshCaseItemSubshell "#!/bin/zsh\ncase $1 in\n  (a) print one\n  (b|c)\n    print two;;\nesac"
prop_checkZshCaseItemSubshell3 = verify checkZshCaseItemSubshell "#!/bin/zsh\ncase $1 in\n  (a) print one;\n  (*.txt) ;;\nesac"
prop_checkZshCaseItemSubshell4 = verify checkZshCaseItemSubshell "#!/bin/zsh\ncase $1 in\n  a) print one;\n  ('-h'|--help)\n    usage;;\nesac"
prop_checkZshCaseItemSubshell5 = verifyNot checkZshCaseItemSubshell "#!/bin/zsh\ncase $1 in\n  (a) print one;;\n  (b) print two;;\nesac"
prop_checkZshCaseItemSubshell6 = verifyNot checkZshCaseItemSubshell "#!/bin/zsh\ncase $1 in\n  (a) cd x; (make install);;\nesac"
prop_checkZshCaseItemSubshell7 = verifyNot checkZshCaseItemSubshell "#!/bin/zsh\ncase $1 in\n  (a) (make);;\nesac"
prop_checkZshCaseItemSubshell8 = verifyNot checkZshCaseItemSubshell "#!/bin/zsh\ncase $1 in\n  (a) cd x; ($cmd);;\nesac"
prop_checkZshCaseItemSubshell9 = verifyNot checkZshCaseItemSubshell "#!/bin/zsh\ncase $1 in\n  (a) cd x; (make) > log;;\nesac"
prop_checkZshCaseItemSubshell10 = verifyNot checkZshCaseItemSubshell "#!/bin/zsh\ncase $1 in\n  (a) cd x; (make) &\n  wait;;\nesac"
prop_checkZshCaseItemSubshell11 = verifyNot checkZshCaseItemSubshell "#!/bin/zsh\nfoo; (b)\nbar"
prop_checkZshCaseItemSubshell12 = verifyNot checkZshCaseItemSubshell "#!/bin/bash\ncase $1 in\n  (a)\n    echo one;\n  (b)\n    echo two;;\nesac"
prop_checkZshCaseItemSubshell13 = verifyNot checkZshCaseItemSubshell "#!/bin/zsh\ncase $1 in\n  (a)\n    print one\n    (load_cache |& log_refresh);;\nesac"
prop_checkZshCaseItemSubshell14 = verifyNot checkZshCaseItemSubshell "#!/bin/zsh\ncase $1 in\n  (a) print one; (refresh_cache);;\nesac"
-- A semicolon or line break can end the command while leaving its case item open. A following
-- (pattern) can then parse as a subshell that runs the pattern as a command, as in
-- adios-404's bug #23. It counts only when it looks like a case item: a subshell that starts
-- a line after the command before it, holding words made of literals and globs, joined by
-- plain | if there are several. The first command of an item can be a real subshell, and so
-- can one on the same line as the command before it, or one with |&.
checkZshCaseItemSubshell params t =
    when (shellType params == Zsh) $
        case t of
            T_CaseExpression _ _ items ->
                sequence_ [check prev cmd | (_, _, body) <- items, (prev, cmd) <- zip body (drop 1 body)]
            _ -> return ()
  where
    check prev cmd =
        case cmd of
            T_Pipeline _ [] [T_Redirecting _ [] (T_Subshell id [T_Pipeline _ seps cmds])]
                | all isPlainPipe seps && all isPatternWord cmds && startsLaterLine prev id ->
                    warn id 4001 "This runs as a subshell, not as a new case item. Did you forget ;; before it?"
            _ -> return ()
    isPlainPipe (T_Pipe _ "|") = True
    isPlainPipe _ = False
    isPatternWord cmd =
        case cmd of
            T_Redirecting _ [] (T_SimpleCommand _ [] [word]) -> isJust $ getGlobOrLiteralString word
            _ -> False
    startsLaterLine prev id = fromMaybe False $ do
        (_, prevEnd) <- Map.lookup (getId prev) (tokenPositions params)
        (start, _) <- Map.lookup id (tokenPositions params)
        return $ posLine start > posLine prevEnd


prop_checkZshMisplacedBang1 = verifyZshMisplacedBang 1 "#!/bin/zsh\nls | ! grep x"
prop_checkZshMisplacedBang2 = verifyZshMisplacedBang 1 "#!/bin/zsh\n! ls | ! ls"
prop_checkZshMisplacedBang3 = verifyZshMisplacedBang 1 "#!/bin/zsh\nfoo=bar ! ls"
prop_checkZshMisplacedBang4 = verifyZshMisplacedBang 1 "#!/bin/zsh\nfoo=(bar baz) ! ls"
prop_checkZshMisplacedBang5 = verifyZshMisplacedBang 1 "#!/bin/zsh\nfoo=bar ! :"
prop_checkZshMisplacedBang6 = verifyZshMisplacedBang 0
    "#!/bin/zsh\n! ls | grep x\nls && ! grep x\nls || ! grep x\nls; ! grep x\nif ! grep x; then :; fi\n{ ! ls; }\nx=$( ! ls )\n! foo=bar ls\n! ! true"
prop_checkZshMisplacedBang7 = verifyZshMisplacedBang 0 "#!/bin/zsh\nfoo=bar '!' ls"
prop_checkZshMisplacedBang7b = verifyZshMisplacedBang 0 "#!/bin/zsh\nfoo=bar \\! ls"
prop_checkZshMisplacedBang7c = verifyZshMisplacedBang 0 "#!/bin/zsh\nls | '!' x"
prop_checkZshMisplacedBang8 = all (verifyZshMisplacedBang 0 . script) ["bash", "sh", "ksh"]
  where script shell = "#!/bin/" ++ shell ++ "\nfoo=bar ! ls\n>/dev/null ! :\nls | ! grep x"
prop_checkZshMisplacedBang9 = verifyZshMisplacedBang 0 "#!/bin/zsh\nfn() { : && ! ; : }\nfn2() { ! {!} && ! (!) }"

prop_checkZshMisplacedBangPipeWord = all (verifyZshMisplacedBang 0)
    [ "#!/bin/zsh\n: | !helper"
    , "#!/bin/zsh\n: |& !helper"
    , "#!/bin/zsh\n: | !\\\nhelper"
    , "#!/bin/zsh\n: | { ! :; }" ]
    && verifyZshMisplacedBang 1 "#!/bin/zsh\n: |& ! :"
prop_checkZshMisplacedBangContinuation =
    all (verifyZshMisplacedBang 1) ["#!/bin/zsh\nv=1 !\\\n  :", "#!/bin/zsh\n: | !\\\n  :"]
    && verifyZshMisplacedBang 0 "#!/bin/zsh\nv=1 \\!\\\n  :"
prop_checkZshMisplacedBangRecoveredSpace =
    all (maybe False (\codes -> 1018 `elem` codes && 4003 `notElem` codes) . zshMisplacedBangCodes)
        [ "#!/bin/zsh\nv=one\xA0! :"
        , "#!/bin/zsh\nv=one !\xA0:"
        , "#!/bin/zsh\n: |\xA0! :" ]
    && verifyZshMisplacedBang 1 "#!/bin/zsh\nv=one\t! :"
prop_checkZshMisplacedBangRedirection =
    all (verifyZshMisplacedBang 1)
        [ "#!/bin/zsh\n>/dev/null ! :"
        , "#!/bin/zsh\n: | >/dev/null ! :"
        , "#!/bin/zsh\n</dev/null ! :"
        , "#!/bin/zsh\n2>/dev/null ! :"
        , "#!/bin/zsh\n>&2 ! :"
        , "#!/bin/zsh\nv=1 >/dev/null ! :" ]
    && all (verifyZshMisplacedBang 0)
        [ "#!/bin/zsh\n! >/dev/null :"
        , "#!/bin/zsh\n>/dev/null '!' :"
        , "#!/bin/zsh\n>/dev/null \\! :"
        , "#!/bin/zsh\n: >/dev/null !"
        , "#!/bin/zsh\n: > !" ]
prop_checkZshMisplacedBangDisabled = verifyZshMisplacedBang 0
    "#!/bin/zsh\n# shellcheck disable=SC4003\n>/dev/null ! :\n: | ! :"

prop_checkZshComplexAfterAssignment = all (verifyZshParseCode 4004 1)
        [ "#!/bin/zsh\nfoo=bar ( :; )"
        , "#!/bin/zsh\nfoo=bar (x)"
        , "#!/bin/zsh\nfoo=bar (( x ))"
        , "#!/bin/zsh\nfoo=bar ((x))"
        , "#!/bin/zsh\nfoo=bar [[ -n x ]]"
        , "#!/bin/zsh\nfoo=bar { :; }"
        , "#!/bin/zsh\nfoo=bar {a,b}"
        , "#!/bin/zsh\nfoo=bar repeat 2 :"
        , "#!/bin/zsh\nfoo=bar coproc cat"
        , "#!/bin/zsh\nfoo=bar if true; then :; fi"
        , "#!/bin/zsh\nv=x i\\\nf :; then :; fi"
        , "#!/bin/zsh\nv=x if>out"
        , "#!/bin/zsh\nfoo=(a b) [[ -n x ]]"
        , "#!/bin/zsh\nfoo=bar >f (( x ))"
        , "#!/bin/zsh\nfoo=bar [[\\\n -n x ]]" ]
    && all (verifyZshParseCode 4004 0)
        [ "#!/bin/zsh\nfoo=bar [[x]]"
        , "#!/bin/zsh\nfoo=bar if[[ x"
        , "#!/bin/zsh\nfoo=bar !(x)"
        , "#!/bin/zsh\nfoo=bar \"(\" x"
        , "#!/bin/zsh\nfoo=bar \\[[ x ]]"
        , "#!/bin/zsh\nfoo=bar nocorrect ls"
        , "#!/bin/zsh\nfoo=bar noglob ls"
        , "#!/bin/zsh\nfoo=bar format x"
        , "#!/bin/zsh\nfoo=bar ifconfig"
        , "#!/bin/zsh\nv=x if<1-3>"
        , "#!/bin/zsh\n>f ( :; )\n>f [[ -n x ]]\n>f { :; }\n>f if true; then :; fi"
        , "#!/bin/zsh\n# shellcheck disable=SC4004\nfoo=bar [[ -n x ]]" ]
    && all (verifyZshParseCode 4004 0 . script) ["bash", "sh", "ksh"]
  where script shell = "#!/bin/" ++ shell ++ "\nfoo=bar [[ -n x ]]"
prop_checkZshComplexAfterAssignmentRecoveredSpace =
    verifyZshParseCode 4004 0 "#!/bin/zsh\nv=one\xA0[[ x ]]"

prop_checkZshClosingWordBeforeRedirection =
    verifyZshParseCode 1089 1 "#!/bin/zsh\nv=x fi>out"

prop_checkBashAssignmentBeforeCompound =
    verifyZshParseCode 1088 1 "#!/bin/bash\nfoo=bar ( :; )"
    && verifyZshParseCode 1088 0 "#!/bin/bash\nfoo=bar [[ -n x ]]"

prop_checkZshNocorrect = all (verifyZshParseCode 4005 1)
        [ "#!/bin/zsh\nnocorrect [[ x ]]"
        , "#!/bin/zsh\nnocorrect ( cmd )"
        , "#!/bin/zsh\nnocorrect ( )"
        , "#!/bin/zsh\nnoco\\\nrrect ( )"
        , "#!/bin/zsh\nnocorrect (( x ))"
        , "#!/bin/zsh\nnocorrect { cmd; }"
        , "#!/bin/zsh\nnocorrect ! cmd"
        , "#!/bin/zsh\nnocorrect if true; then :; fi"
        , "#!/bin/zsh\nnocorrect time ls"
        , "#!/bin/zsh\nnocorrect ti\\\nme ls"
        , "#!/bin/zsh\nnocorrect"
        , "#!/bin/zsh\nnocorrect ;"
        , "#!/bin/zsh\nnocorrect &! :"
        , "#!/bin/zsh\nnocorrect\n:" ]
    && all (verifyZshParseCode 4005 0)
        [ "#!/bin/zsh\nnocorrect -x"
        , "#!/bin/zsh\nnocorrect () { :; }"
        , "#!/bin/zsh\nnocorrect foo=bar ls"
        , "#!/bin/zsh\nnocorrect noglob ls"
        , "#!/bin/zsh\nnocorrect >f ls"
        , "#!/bin/zsh\nnocorrect &>out :"
        , "#!/bin/zsh\nnocorrect &>out"
        , "#!/bin/zsh\nnocorrect &>>out :"
        , "#!/bin/zsh\nnocorrect &>|out :"
        , "#!/bin/zsh\nnocorrect mkdir dir"
        , "#!/bin/zsh\nnocorrect !x"
        , "#!/bin/zsh\nnocorrect \xA0[[ x ]]"
        , "#!/bin/zsh\nnocorrect \xA0 [[ x ]]"
        , "#!/bin/zsh\n\\nocorrect"
        , "#!/bin/zsh\nn\\ocorrect"
        , "#!/bin/zsh\nnocorrect \\time ls"
        , "#!/bin/zsh\n'nocorrect' [[ x ]]"
        , "#!/bin/zsh\nf() { nocorrect }"
        , "#!/bin/zsh\n{ nocorrect }"
        , "#!/bin/zsh\necho nocorrect"
        , "#!/bin/zsh\n( nocorrect )"
        , "#!/bin/zsh\n(nocorrect)"
        , "#!/bin/zsh\ncase a in a) nocorrect ;; esac"
        , "#!/bin/zsh\ncase a in a) nocorrect;& b) : ;; esac"
        , "#!/bin/zsh\nif nocorrect; then :; fi"
        , "#!/bin/zsh\nwhile nocorrect\ndo :; done"
        , "#!/bin/zsh\nif :; then :; elif nocorrect; then :; fi"
        , "#!/bin/zsh\nx=`nocorrect`" ]
    && all (verifyZshParseCode 4005 1)
        [ "#!/bin/zsh\nif true; then nocorrect; fi"
        , "#!/bin/zsh\nfor i in 1; do nocorrect; done" ]
    && verifyZshParseCode 4005 0 "#!/bin/bash\nnocorrect [[ x ]]"

prop_checkZshDoubleBang = all (verifyZshParseCode 2325 1)
        [ "#!/bin/zsh\n! ! true"
        , "#!/bin/zsh\n! ! true | cat"
        , "#!/bin/zsh\nif ! ! true; then :; fi" ]
    && all (verifyZshParseCode 2325 0)
        [ "#!/bin/zsh\n! true"
        , "#!/bin/zsh\n! !x"
        , "#!/bin/zsh\n!! cmd"
        , "#!/bin/zsh\n! { ! true; }"
        , "#!/bin/zsh\n! '!' true"
        , "#!/bin/zsh\n! \xA0! :"
        , "#!/bin/zsh\n! \xA0 ! :"
        , "#!/bin/bash\n! ! true" ]

-- Prefix cases are parser notes because they need the original token
-- boundaries. Exercise both sources of SC4003 in the same tests.
verifyZshMisplacedBang = verifyZshParseCode 4003
verifyZshParseCode code expected script =
    fmap (length . filter (== code)) (zshMisplacedBangCodes script) == Just expected
zshMisplacedBangCodes script = do
    let parsed = pScript script
    root <- prRoot parsed
    let spec = defaultSpec parsed
    let params = makeParameters spec
    let analyzed = filterByAnnotation spec params (runNodeAnalysis checkZshMisplacedBang params root)
    return $ map (cCode . pcComment) (prComments parsed) ++ map (cCode . tcComment) analyzed

-- The parser recovers a misplaced reserved-word ! as a negated stage.
checkZshMisplacedBang params t =
    when (shellType params == Zsh) $
        case t of
            T_Pipeline _ _ (_:rest) -> mapM_ pipeBang rest
            _ -> return ()
  where
    pipeBang (T_Banged id _) =
        err id 4003 "In zsh, a bare ! after a pipe is a parse error. Put ! before the whole pipeline or negate a grouped stage, as in a | { ! b; }."
    pipeBang _ = return ()

prop_checkZshArithmeticGlob1 = verify checkZshArithmeticGlob "#!/bin/zsh\nshift (( $2 - 1 )) words"
prop_checkZshArithmeticGlob2 = verify checkZshArithmeticGlob "#!/bin/zsh\nf() { return (( ret + 1 )); }"
prop_checkZshArithmeticGlob3 = verify checkZshArithmeticGlob "#!/bin/zsh\nexit ((code))"
prop_checkZshArithmeticGlob4 = verifyNot checkZshArithmeticGlob "#!/bin/zsh\nshift $(( $2 - 1 )) words"
prop_checkZshArithmeticGlob5 = verifyNot checkZshArithmeticGlob "#!/bin/zsh\n(( n = n + 1 ))"
prop_checkZshArithmeticGlob6 = verifyNot checkZshArithmeticGlob "#!/bin/zsh\nshift ((a|b)) ((a)|(b)) ((#i)n)"
prop_checkZshArithmeticGlob7 = verifyNot checkZshArithmeticGlob "#!/bin/zsh\nprint -rl -- (( n + 1 )) ((draft *)) (($stem*)) ((*.zsh))"
prop_checkZshArithmeticGlob8 = verifyNot checkZshArithmeticGlob "#!/bin/zsh\nshift '(( n - 1 ))' \"(( n ))\""
prop_checkZshArithmeticGlob9 = verifyNot checkZshArithmeticGlob "#!/bin/zsh\nif (( n > 1 )); then print ok; fi"
prop_checkZshArithmeticGlob10 = verifyNot checkZshArithmeticGlob "#!/bin/zsh\nT_SUB \"adds a plugin\" ((\n  zplug foo/bar\n  t_ok $? \"added\"\n))"
prop_checkZshArithmeticGlob11 = verifyNot checkZshArithmeticGlob "#!/bin/zsh\nnoglob shift (( $n - 1 ))"
prop_checkZshArithmeticGlob12 =
    verify checkZshArithmeticGlob script && verifyTreeFix (runNodeAnalysis checkZshArithmeticGlob) script script
  where script = "#!/bin/zsh\nbuiltin shift (( $n * 2 )) words"
prop_checkZshArithmeticGlob13 = verifyTreeFix (runNodeAnalysis checkZshArithmeticGlob)
    "#!/bin/zsh\nshift (( $2 - 1 )) words"
    "#!/bin/zsh\nshift $(( $2 - 1 )) words"
prop_checkZshArithmeticGlob14 =
    verify checkZshArithmeticGlob script && verifyTreeFix (runNodeAnalysis checkZshArithmeticGlob) script script
  where script = "#!/bin/zsh\nf() { return ((n *)); }"
prop_checkZshArithmeticGlob15 =
    verify checkZshArithmeticGlob script && verifyTreeFix (runNodeAnalysis checkZshArithmeticGlob) script script
  where script = "#!/bin/zsh\nexit ((1 2))"
prop_checkZshArithmeticGlob16 = verifyNot checkZshArithmeticGlob "#!/bin/zsh\nitems=(one two)\ntarget=items\nshift 1 ((items))\nshift ((items))\nshift (($target))\nshift (( n ))\nshift ((n *)) words\nshift ((1 2)) words"
prop_checkZshArithmeticGlob17 = verify checkZshArithmeticGlob "#!/bin/zsh\nshift -p (( n + 1 )) words"
prop_checkZshArithmeticGlob18 = verifyNot checkZshArithmeticGlob "#!/bin/zsh\nreturn 0 ((x)); exit $(( n )) ((y))"
prop_checkZshArithmeticGlob19 =
    verify checkZshArithmeticGlob script && verifyTreeFix (runNodeAnalysis checkZshArithmeticGlob) script script
  where script = "#!/bin/zsh\nf() { return ((n++1)); }"
prop_checkZshArithmeticGlob20 = verifyTreeFix (runNodeAnalysis checkZshArithmeticGlob)
    "#!/bin/zsh\nshift ((2)) words\nf() { return (( n + +1 )); }"
    "#!/bin/zsh\nshift $((2)) words\nf() { return $(( n + +1 )); }"
prop_checkZshArithmeticGlob21 = verifyNot checkZshArithmeticGlob
    "#!/bin/zsh\nshift ((items*n))\nreturn ((items*n))\nexit ((x[0-9]))"
prop_checkZshArithmeticGlob22 = verifyNot checkZshArithmeticGlob
    "#!/bin/zsh\nf() { return ((n\\+1)); }"
prop_checkZshArithmeticGlob23 =
    verifyCodes checkZshArithmeticGlob [4002, 4002] script
        && verifyTreeFix (runNodeAnalysis checkZshArithmeticGlob) script script
  where script = "#!/bin/zsh\nf() { return ((++n)); }\nexit ((n--1))"
prop_checkZshArithmeticGlob24 = verifyNot checkZshArithmeticGlob
    "#!/bin/zsh\nshift() { print -rl -- \"$@\"; }\nshift (( n + 1 ))\ncommand shift (( n + 1 ))"
prop_checkZshArithmeticGlob25 = verifyNot checkZshArithmeticGlob
    "#!/bin/zsh\nf() { setopt localoptions nullglob; return ((ret)); }"
prop_checkZshArithmeticGlob26 = verifyTreeFix (runNodeAnalysis checkZshArithmeticGlob)
    "#!/bin/zsh\nshift -- ((2)) words"
    "#!/bin/zsh\nshift -- $((2)) words"
prop_checkZshArithmeticGlob27 = verify checkZshArithmeticGlob
    "#!/bin/zsh\nf() { setopt localoptions nullglob; return ((ret)); }\nshift (( $2 - 1 )) words"
prop_checkZshArithmeticGlob28 =
    verify checkZshArithmeticGlob script && verifyTreeFix (runNodeAnalysis checkZshArithmeticGlob) script script
  where script = "#!/bin/zsh\nexit ((1 / 0))"
prop_checkZshArithmeticGlob29 = all (verifyNot checkZshArithmeticGlob) [
    "#!/bin/zsh\nsetopt NO_CASE_GLOB\nf() { return ((n)); }",
    "#!/bin/zsh\nf() { setopt localoptions; unsetopt CASE_GLOB; return ((n)); }"
    ]
prop_checkZshArithmeticGlob30 = verifyNot checkZshArithmeticGlob
    "#!/bin/zsh\nalias -g shift=print\nbuiltin shift (( n + 1 ))"

-- In an argument, (( )) is a pattern group inside a pattern group. Bug #31
-- passes (( $2 - 1 )) as shift's count. The count is optional, so a pattern
-- that could select an array by name is ambiguous even in first position.
checkZshArithmeticGlob params t =
    when (shellType params == Zsh) $
        case t of
            T_SimpleCommand _ _ (cmd:args)
                | getUnquotedLiteral cmd == Just "builtin"
                , builtin:operands <- args -> checkBuiltin True builtin operands
                | otherwise -> checkBuiltin False cmd args
            _ -> return ()
  where
    checkBuiltin explicit cmd args =
        case getUnquotedLiteral cmd of
            Just name | name `elem` ["shift", "return", "exit"] ->
                mapM_ (check explicit name) $ listToMaybe $
                    if name == "shift" then shiftOperands args else args
            _ -> return ()

    shiftOperands args =
        case dropWhile ((== Just "-p") . getLiteralString) args of
            flag:rest | getLiteralString flag == Just "--" -> rest
            operands -> operands

    check explicit name word =
        case word of
            T_NormalWord id [T_Extglob _ "" [T_NormalWord _ [T_Extglob _ "" [T_NormalWord _ parts]]]]
                | Just source <- concat <$> mapM sourcePart parts
                , any (/= ' ') source
                , '*' `notElem` source || spacedStar source
                , not (redefined explicit name)
                , not (isZshNoglobbed params word || globbingChanged word) -> do
                    let valid = isArithmetic source
                    when (name /= "shift" || valid && isCount source) $
                        if valid && all (`notElem` "*/%") source
                        then warnWithFix id 4002 "In zsh, (( )) in an argument is a glob pattern, not arithmetic. Use $(( )) to pass the result." $
                            fixWith [replaceStart id params 0 "$"]
                        else warn id 4002 "In zsh, (( )) in an argument is a glob pattern, not arithmetic. Write the number as a valid $(( ))."
            _ -> return ()

    root = rootNode params
    -- A global alias can rewrite the target name even after builtin.
    redefined explicit name =
        Map.member dispatchName (functions root)
        || Map.member dispatchName scriptAliases
        || explicit && Map.member name scriptAliases
      where
        dispatchName = if explicit then "builtin" else name
        scriptAliases = aliases root

    globbingChanged word = hasNoglob params || hasZshGlobSubst params
        || any changesGlobbing (zshOptionChanges root)
        || any (any changesGlobbing . zshOptionChanges) (mapMaybe scopeBody path)
      where
        path = NE.toList $ getPath (parentMap params) word

    scopeBody token =
        case token of
            T_Function _ _ _ _ body -> Just body
            T_AnonymousFunction _ _ body -> Just body
            T_Subshell id commands -> Just $ T_BraceGroup id commands
            T_DollarExpansion id commands -> Just $ T_BraceGroup id commands
            T_Backticked id commands -> Just $ T_BraceGroup id commands
            T_ProcSub id _ commands -> Just $ T_BraceGroup id commands
            _ -> Nothing
    changesGlobbing change =
        case change of
            ZshSetOption option ->
                option `elem` ["noglob", "nonomatch", "nullglob", "cshnullglob", "globsubst", "shwordsplit", "nocaseglob"]
            ZshUnsetOption option -> option `elem` ["glob", "nomatch", "caseglob"]
            _ -> False

    -- A literal count operator or a space beside * rules out a bare array
    -- name. A compact wildcard such as items*n can still select itemsn.
    spacedStar source = " * " `isInfixOf` source || " *" `isSuffixOf` dropWhileEnd (== ' ') source
    isCount source = isDecimal (dropWhile (== ' ') $ dropWhileEnd (== ' ') source)
        || any (`elem` "+-/%") source || spacedStar source

    -- Check spans because literals in the pattern AST have already lost escapes.
    -- Join the exact parts before parsing so operators can cross token boundaries.
    sourcePart part = do
        source <- case part of
            T_Literal _ text | all isArithmeticChar text -> Just text
            T_Glob _ "*" -> Just "*"
            _ -> parameterSource part
        (start, end) <- Map.lookup (getId part) (tokenPositions params)
        guard $ posLine start == posLine end
            && posColumn end - posColumn start == fromIntegral (length source)
        return source

    isArithmeticChar c = isVariableChar c || c `elem` " +-*/%<>!&=,."
    parameterSource (T_DollarBraced _ braced (T_NormalWord _ [T_Literal _ ref]))
        | isVariableName ref || not (null ref) && all isDigit ref =
            Just $ if braced then "${" ++ ref ++ "}" else "$" ++ ref
    parameterSource _ = Nothing

    -- Require the complete replacement to parse as arithmetic. The parser can
    -- also interpret $(( as the start of a command substitution.
    isArithmetic source = isJust $ do
        let parsed = pScript ("#!/bin/zsh\n: $((" ++ source ++ "))\n")
        guard $ null (prComments parsed)
        T_Annotation _ _ (T_Script _ _ [T_Pipeline _ [] [cmd]]) <- prRoot parsed
        [_, T_NormalWord _ [T_DollarArithmetic _ expression]] <- getCommandArgv cmd
        guard $ readOnlyArithmetic expression

    readOnlyArithmetic expression =
        case expression of
            TA_Sequence _ [term] -> readOnlyArithmetic term
            TA_Variable _ var [] -> isVariableName var
            TA_Expansion _ [T_Literal _ literal] -> isDecimal literal
            TA_Expansion _ [param] -> isJust $ parameterSource param
            TA_Unary _ op term ->
                op `elem` ["+", "-", "!"] && readOnlyArithmetic term
            TA_Binary _ _ lhs rhs -> readOnlyArithmetic lhs && readOnlyArithmetic rhs
            _ -> False

    isDecimal "0" = True
    isDecimal (first:rest) = first `elem` ['1'..'9'] && all isDigit rest
    isDecimal _ = False

prop_checkZshCopiedDefault1 = verify checkZshCopiedDefault "#!/bin/zsh\nSPACESHIP_PERL_ASYNC=\"${SPACESHIP_PHP_ASYNC=true}\""
prop_checkZshCopiedDefault2 = verify checkZshCopiedDefault "#!/bin/zsh\nSPACESHIP_HG_STATUS_STASHED=${SPACESHIP_HG_STATUS_STATUD:=\"$\"}"
prop_checkZshCopiedDefault3 = verify checkZshCopiedDefault "#!/bin/zsh\nf() { local MY_TOOL_ASYNC=\"${MY_TOOL_SHOW=true}\"; }"
prop_checkZshCopiedDefault4 = verifyNot checkZshCopiedDefault "#!/bin/zsh\nSPACESHIP_PERL_ASYNC=\"${SPACESHIP_PERL_ASYNC=true}\""
prop_checkZshCopiedDefault5 = verifyNot checkZshCopiedDefault "#!/bin/zsh\nNVM_DIR_LOCAL=\"${NVM_DIR_HOME:-$HOME}\""
prop_checkZshCopiedDefault6 = verifyNot checkZshCopiedDefault "#!/bin/zsh\nMY_ASYNC=\"${MY_SHOW=true}\""
prop_checkZshCopiedDefault7 = verifyNot checkZshCopiedDefault "#!/bin/zsh\nA_B_C=\"${A_X_Y=1}\""
prop_checkZshCopiedDefault8 = verifyNot checkZshCopiedDefault "#!/bin/zsh\nA_B_C=\"${A_B_X=1} more\""
prop_checkZshCopiedDefault9 = verifyNot checkZshCopiedDefault "#!/bin/bash\nSPACESHIP_PERL_ASYNC=\"${SPACESHIP_PHP_ASYNC=true}\""
prop_checkZshCopiedDefault10 = verifyNot checkZshCopiedDefault "#!/bin/zsh\nA_B_C=\"${A_B_C_D=1}\""
prop_checkZshCopiedDefault11 = verifyNot checkZshCopiedDefault "#!/bin/zsh\nAPP_UI_TITLE+=\"${APP_UI_SUFFIX=-demo}\""
prop_checkZshCopiedDefault12 = verifyNot checkZshCopiedDefault "#!/bin/zsh\n_APP_BG=\"${_APP_FG=black}\""
prop_checkZshCopiedDefault13 = verify checkZshCopiedDefault "#!/bin/zsh\n_MY_APP_BG=\"${_MY_APP_FG=black}\""
-- A default copied from a block for a similar name, as in spaceship's perl section:
-- SPACESHIP_PERL_ASYNC="${SPACESHIP_PHP_ASYNC=true}" ignores the user's
-- SPACESHIP_PERL_ASYNC and sets SPACESHIP_PHP_ASYNC instead. It counts only when
-- the value is just one ${NAME=default} or ${NAME:=default}, and the two names
-- have three or more parts split by _ with one part different. ${NAME:-x}
-- only reads NAME, which is often meant.
checkZshCopiedDefault params t =
    when (shellType params == Zsh) $
        case t of
            T_Assignment _ Assign target [] value ->
                case defaultOf value of
                    Just (id, source, op) | copied target source ->
                        warn id 4006 $ "This sets the default of " ++ source ++ ", not " ++ target
                            ++ ". Did you mean ${" ++ target ++ op ++ "...}?"
                    _ -> return ()
            _ -> return ()
  where
    defaultOf value =
        case value of
            T_NormalWord _ [T_DoubleQuoted _ [part]] -> braced part
            T_NormalWord _ [part] -> braced part
            _ -> Nothing
    braced (T_DollarBraced id True content) =
        let text = concat (oversimplify content)
            (name, rest) = span isVariableChar text
        in case filter (`isPrefixOf` rest) ["=", ":="] of
            op:_ | not (null name) -> Just (id, name, op)
            _ -> Nothing
    braced _ = Nothing
    copied target source =
        let a = splitParts target
            b = splitParts source
        in target /= source && length a >= 3 && length a == length b
            && length (filter id (zipWith (/=) a b)) == 1
    splitParts = filter (not . null) . split
    split name = case break (== '_') name of
        (part, _:rest) -> part : split rest
        (part, []) -> [part]

prop_checkZshShortestRepeatGroup = verifyNot checkZshShortestRepeat "#!/bin/zsh\nsetopt extendedglob\nv=${(M)x#(|a)##} ${(M)x%(a|)#} ${(M)x#(a||b)##}"
prop_checkZshShortestRepeatNot = verifyNot checkZshShortestRepeat "#!/bin/zsh\nsetopt extendedglob\nv=${(M)x#^a#} ${(M)x#a~b#} ${(M)x%^a#b}"
prop_checkZshShortestRepeatFlags = verify checkZshShortestRepeat "#!/bin/zsh\nsetopt extendedglob\nv=${(M)x%(#i)a#}"
prop_checkZshShortestRepeatRange1 = verify checkZshShortestRepeat "#!/bin/zsh\nsetopt extendedglob\nv=${(M)x%<->##}"
prop_checkZshShortestRepeatRange2 = verify checkZshShortestRepeat "#!/bin/zsh\nsetopt extendedglob\nv=${(M)x#a<1-9>#}"
prop_checkZshShortestRepeatLocal1 = verifyNot checkZshShortestRepeat "#!/bin/zsh\nf() { setopt localoptions extendedglob; }\nf\nv=${(M)x#a#}"
prop_checkZshShortestRepeatLocal2 = verify checkZshShortestRepeat "#!/bin/zsh\nf() { setopt localoptions extendedglob; v=${(M)x#a#}; }"
prop_checkZshShortestRepeatLocal3 = verify checkZshShortestRepeat "#!/bin/zsh\nf() { emulate -L zsh -o extendedglob; v=${(M)x#a#}; }"
prop_checkZshShortestRepeatLocal4 = verify checkZshShortestRepeat "#!/bin/zsh\nf() { setopt extendedglob; }\nf\nv=${(M)x#a#}"
prop_checkZshShortestRepeatGroup2 = verifyNot checkZshShortestRepeat "#!/bin/zsh\nsetopt extendedglob\nv=${(M)x#((|a))##} ${(M)x%((a|))##}"
prop_checkZshShortestRepeatAnchor = verifyNot checkZshShortestRepeat "#!/bin/zsh\nsetopt extendedglob\nv=${(M)x%a##(#s)} ${(M)x#a#(#e)}"
prop_checkZshShortestRepeatFlags2 = verify checkZshShortestRepeat "#!/bin/zsh\nsetopt extendedglob\nv=${(M)x#a##(#i)}"
prop_checkZshShortestRepeatLocal5 = verifyNot checkZshShortestRepeat "#!/bin/zsh\nsetopt extendedglob\nunsetopt extendedglob\nv=${(M)x#a#}"
prop_checkZshShortestRepeatLocal6 = verify checkZshShortestRepeat "#!/bin/zsh\nunsetopt extendedglob\nsetopt extendedglob\nv=${(M)x#a#}"
prop_checkZshShortestRepeatLocal7 = verifyNot checkZshShortestRepeat "#!/bin/zsh\nsetopt extendedglob\nf() { emulate -L zsh; v=${(M)x#a#}; }"
prop_checkZshShortestRepeatLocal8 = verify checkZshShortestRepeat "#!/bin/zsh\nsetopt extendedglob\nf() { emulate -L zsh; setopt extendedglob; v=${(M)x#a#}; }"
prop_checkZshShortestRepeatLocal10 = verifyNot checkZshShortestRepeat "#!/bin/zsh\nsetopt extendedglob\nf() { emulate -L zsh; g() { v=${(M)x#a#}; }; g; }"
prop_checkZshShortestRepeatLocal9 = verifyNot checkZshShortestRepeat "#!/bin/zsh\nsetopt extendedglob\nemulate zsh\nv=${(M)x#a#}"
prop_checkZshShortestRepeat1 = verify checkZshShortestRepeat "#!/bin/zsh\nsetopt extendedglob\nv=${(M)${\"$(python -V 2>&1)\":7}#[^.]##.[^.]##}"
prop_checkZshShortestRepeat2 = verify checkZshShortestRepeat "#!/bin/zsh\nsetopt extendedglob\nv=${x#[[:space:]]#}"
prop_checkZshShortestRepeat3 = verify checkZshShortestRepeat "#!/bin/zsh\nsetopt extendedglob\nv=${(M)x%[0-9]##}"
prop_checkZshShortestRepeat4 = verify checkZshShortestRepeat "#!/bin/zsh\nsetopt extendedglob\nv=\"${x%(ab)##.txt}\""
prop_checkZshShortestRepeat5 = verifyNot checkZshShortestRepeat "#!/bin/zsh\nsetopt extendedglob\nv=${(M)${\"$(python -V 2>&1)\":7}##[^.]##.[^.]##}"
prop_checkZshShortestRepeat6 = verifyNot checkZshShortestRepeat "#!/bin/zsh\nv=${x#a#}"
prop_checkZshShortestRepeat7 = verifyNot checkZshShortestRepeat "#!/bin/zsh\nsetopt extendedglob\nv=${x#\"a#\"}"
prop_checkZshShortestRepeat8 = verifyNot checkZshShortestRepeat "#!/bin/zsh\nsetopt extendedglob\nv=${#x}"
prop_checkZshShortestRepeat9 = verifyNot checkZshShortestRepeat "#!/bin/bash\nshopt -s extglob\nv=${x#a#}"
prop_checkZshShortestRepeat10 = verifyNot checkZshShortestRepeat "#!/bin/zsh\nsetopt extendedglob\nv=${x#*/}"
prop_checkZshShortestRepeat11 = verifyNot checkZshShortestRepeat "#!/bin/zsh\nsetopt extendedglob\nv=${x#a\\#}"
prop_checkZshShortestRepeat12 = verifyNot checkZshShortestRepeat "#!/bin/zsh\nsetopt extendedglob\nv=${x%%[0-9]##}"
prop_checkZshShortestRepeat13 = verifyNot checkZshShortestRepeat "#!/bin/zsh\nsetopt extendedglob\nv=${x%.[^.]#}"
prop_checkZshShortestRepeat14 = verifyNot checkZshShortestRepeat "#!/bin/zsh\nsetopt extendedglob\nv=${x#(#i)abc}"
-- With EXTENDED_GLOB, X# repeats X zero or more times and X## one or more times.
-- ${var#pattern} and ${var%pattern} take the shortest match, so a repetition at the
-- far end of the pattern (the end for #, the start for %) matches X the fewest times
-- possible: never for X#, once for X##. ${(M)${"$(python -V 2>&1)":7}#[^.]##.[^.]##}
-- in oh-my-zsh's python plugin gave 3.1 for Python 3.12: ## was meant.
checkZshShortestRepeat params t =
    when (shellType params == Zsh && zshExtendedGlobAt params t) $
        case t of
            T_DollarBraced id True content@(T_NormalWord _ parts)
                | not (null parts) && unquoted (last parts) && unquoted (head parts) ->
                    forM_ (shortest (concat (oversimplify content))) $ \(op, element, times) ->
                        warn id 4007 $ "In ${var" ++ op ++ "pattern}, " ++ op ++ " takes the shortest match, so "
                            ++ element ++ " here matches " ++ times ++ ". Did you mean " ++ op ++ op ++ "?"
            _ -> return ()
  where
    unquoted part = case part of
        T_DoubleQuoted {} -> False
        T_SingleQuoted {} -> False
        T_DollarSingleQuoted {} -> False
        _ -> True

    shortest text = do
        rest <- afterReference (dropFlags text)
        case rest of
            '#':'#':_ -> Nothing
            '#':pattern | plain pattern -> trailing (dropTrailingFlags pattern) >>= \(e, n) -> return ("#", e, n)
            '%':'%':_ -> Nothing
            '%':pattern | plain pattern -> leading (dropGlobFlags pattern) >>= \(e, n) -> return ("%", e, n)
            _ -> Nothing

    -- ^ and ~ change what the whole pattern matches, as in ^a# or a~b#, and
    -- (#s) and (#e) anchor it, as in a##(#s)
    plain s = not ("(#s" `isInfixOf` s || "(#e" `isInfixOf` s) && noExclusion s
    noExclusion s = case s of
        [] -> True
        '\\':_:rest -> noExclusion rest
        '[':rest -> maybe True noExclusion (closing '[' ']' (dropBracketStart rest))
        c:rest -> c `notElem` "~^" && noExclusion rest

    -- Glob flags such as (#i) at the end match no characters, as in a##(#i)
    dropTrailingFlags s
        | not (null s) && last s == ')'
        , Just n <- openingIndex '(' ')' s
        , "(#" `isPrefixOf` drop n s = dropTrailingFlags (take n s)
        | otherwise = s

    -- Glob flags such as (#i) match no characters
    dropGlobFlags s = case s of
        '(':'#':rest | Just after <- closing '(' ')' rest -> dropGlobFlags after
        _ -> s

    -- A group with an empty alternative can match nothing, as in (|a)##
    -- (also a group inside it, as in ((|a))##)
    emptyAlternative e = "(|" `isInfixOf` e || "|)" `isInfixOf` e || "||" `isInfixOf` e

    -- A number range such as <-> or <1-10>
    numberRange e = case e of
        '<':rest@(_:_) | last rest == '>' ->
            let inner = init rest
            in all (\c -> isDigit c || c == '-') inner && length (filter (== '-') inner) == 1
        _ -> False

    dropFlags ('(':rest) = drop 1 (dropWhile (/= ')') rest)
    dropFlags s = s

    afterReference s = case s of
        '#':_ -> Nothing
        '$':'{':rest -> subscript <$> closing '{' '}' rest
        c:rest | isVariableChar c -> Just $ subscript (dropWhile isVariableChar rest)
        c:rest | isSpecialVariableChar c -> Just $ subscript rest
        _ -> Nothing
    subscript ('[':rest) = fromMaybe "" (closing '[' ']' rest)
    subscript s = s

    -- The text after the bracket that closes an open one
    closing open close = go (1 :: Int)
      where
        go 0 s = Just s
        go _ [] = Nothing
        go n (c:s)
            | c == open = go (n + 1) s
            | c == close = go (n - 1) s
            | otherwise = go n s

    times "##" = "once"
    times _ = "zero times"

    trailing pattern = do
        let ops = if "##" `isSuffixOf` pattern then "##" else "#"
        guard $ "#" `isSuffixOf` pattern
        let base = take (length pattern - length ops) pattern
        guard $ not (null base) && last base `notElem` "#\\"
        element <- lastElement base
        guard $ element /= "*"
        return (element ++ ops, times ops)

    lastElement base = case last base of
        ']' -> fmap (\n -> drop n base) (openingIndex '[' ']' base)
        ')' -> do
            n <- openingIndex '(' ')' base
            let e = drop n base
            guard $ not ("(#" `isPrefixOf` e) && not (emptyAlternative e)
            return e
        '>' | Just n <- openingIndex '<' '>' base, numberRange (drop n base) -> Just (drop n base)
        c | c `elem` "*?" -> Just [c]
        c -> Just [c]

    -- Index of the bracket that opens the one closing at the end of s
    openingIndex open close s = go (1 :: Int) (length s - 2)
      where
        go n i
            | i < 0 = Nothing
            | s !! i == close = go (n + 1) (i - 1)
            | s !! i == open = if n == 1 then Just i else go (n - 1) (i - 1)
            | otherwise = go n (i - 1)

    leading pattern = do
        (element, rest) <- firstElement pattern
        guard $ element /= "*"
        let ops = if "##" `isPrefixOf` rest then "##" else "#"
        guard $ "#" `isPrefixOf` rest && not ("###" `isPrefixOf` rest)
        return (element ++ ops, times ops)

    firstElement s = case s of
        '[':rest -> do
            after <- closing '[' ']' (dropBracketStart rest)
            return (take (length s - length after) s, after)
        '(':'#':_ -> Nothing
        '(':rest -> do
            after <- closing '(' ')' rest
            let e = take (length s - length after) s
            guard . not $ emptyAlternative e
            return (e, after)
        '<':rest | (inner, '>':after) <- break (== '>') rest, numberRange ("<" ++ inner ++ ">") ->
            Just ("<" ++ inner ++ ">", after)
        '\\':_ -> Nothing
        c:rest | c `notElem` "#~^" -> Just ([c], rest)
        _ -> Nothing
    -- A ] or ^] right after [ is part of the set
    dropBracketStart s = case s of
        '^':']':rest -> rest
        '!':']':rest -> rest
        ']':rest -> rest
        _ -> s

return []
runTests =  $( [| $(forAllProperties) (quickCheckWithResult (stdArgs { maxSuccess = 1 }) ) |])
