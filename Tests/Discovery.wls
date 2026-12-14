Begin["PythonDiscoveryTests`"];
Get[FileNameJoin[{DirectoryName[DirectoryName[$InputFileName]], "Kernel", "Session.wl"}]];

(* Simulate Windows process results without requiring Windows or an installed Python. *)
discover[os_, pathAvailable_, launcherResult_, compatible_:True] := Module[
    {direct = FileNameJoin[{"fixture", If[os === "Windows", "python.exe", "python3"]}],
     installed = "C:\\Users\\Test User\\Python315\\python.exe"},
    Internal`InheritedBlock[{Environment, RunProcess, FileExistsQ, DirectoryQ, findPython},
        Unprotect[Environment, RunProcess, FileExistsQ, DirectoryQ];
        Environment["PATH"] = "fixture";
        FileExistsQ[path_String] := path === installed || (pathAvailable && path === direct);
        DirectoryQ[_String] = False;
        RunProcess[command_List] := Which[
            First[command] === "py.exe", launcherResult,
            First[command] === installed, <|"ExitCode" -> 0, "StandardOutput" -> ToString[compatible]|>,
            First[command] === direct, <|"ExitCode" -> 0, "StandardOutput" -> "True"|>,
            True, $Failed
        ];
        DownValues[findPython] = DownValues[findPython] /. HoldPattern[$OperatingSystem] -> os;
        findPython[]
    ]
];

launcherSuccess = <|"ExitCode" -> 0,
    "StandardOutput" -> "C:\\Users\\Test User\\Python315\\python.exe\r\n"|>;

tests = {
VerificationTest[
    discover["Windows", False, launcherSuccess],
    "C:\\Users\\Test User\\Python315\\python.exe",
    TestID -> "Windows launcher finds Python outside PATH, preserving spaces"
],

VerificationTest[
    discover["Windows", True, launcherSuccess],
    FileNameJoin[{"fixture", "python.exe"}],
    TestID -> "Compatible PATH interpreter takes priority over launcher"
],

VerificationTest[
    discover["Windows", False, launcherSuccess, False],
    Missing["Python"],
    TestID -> "Launcher interpreter must pass compatibility probe"
],

VerificationTest[
    discover["Windows", False, $Failed],
    Missing["Python"],
    TestID -> "Missing launcher preserves missing Python result"
],

VerificationTest[
    discover["Windows", False, <|"ExitCode" -> 1, "StandardOutput" -> launcherSuccess["StandardOutput"]|>],
    Missing["Python"],
    TestID -> "Failed launcher output is ignored"
],

VerificationTest[
    discover["Windows", False, <|"ExitCode" -> 0, "StandardOutput" -> ""|>],
    Missing["Python"],
    TestID -> "Empty launcher output is rejected"
],

VerificationTest[
    discover["Windows", False, <|"ExitCode" -> 0|>],
    Missing["Python"],
    TestID -> "Malformed launcher output is rejected"
],

VerificationTest[
    discover["Linux", False, launcherSuccess],
    Missing["Python"],
    TestID -> "Launcher fallback is Windows only"
],

VerificationTest[
    discover["Linux", True, $Failed],
    FileNameJoin[{"fixture", "python3"}],
    TestID -> "Unix PATH discovery is preserved"
]

};
report = TestReport[tests];
Print["Discovery tests: ", report["TestsSucceededCount"], " passed, ", report["TestsFailedCount"], " failed."];
If[report["TestsFailedCount"] > 0, Print[report["TestsFailed"]]; Exit[1]];
End[];
