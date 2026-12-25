%% SPDX-License-Identifier: BSD-3-Clause
%% SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation

-module(rebar3_sbom_otp).

-export([otp_components/1, otp_version/0, otp_apps/1]).

-define(OTP_GITHUB, <<"https://github.com/erlang/otp">>).

%% Returns OTP/ERTS component info in the same proplist format as dep_info.
%% `Required' are the applications the project lists in its `.app' files; the
%% OTP applications among them are expanded with their own dependencies. The
%% versions are those of the runtime rebar3 runs on, which is the runtime a
%% release built by the same rebar3 bundles.
-spec otp_components(Required :: [atom()]) -> [proplists:proplist()].
otp_components(Required) ->
    OtpVersion = otp_version(),
    ErtsVersion = list_to_binary(erlang:system_info(version)),
    Apps = otp_apps(Required),
    [
        otp_component(OtpVersion),
        erts_component(ErtsVersion, OtpVersion)
        | [app_component(App, OtpVersion) || App <- Apps]
    ].

%% The full OTP version, e.g. 29.1.3. `otp_release' only holds the major
%% version, which is not enough to match advisories fixed in a patch release.
-spec otp_version() -> binary().
otp_version() ->
    Release = erlang:system_info(otp_release),
    File = filename:join([code:root_dir(), "releases", Release, "OTP_VERSION"]),
    case file:read_file(File) of
        {ok, Contents} -> iolist_to_binary(string:trim(Contents));
        {error, _} -> list_to_binary(Release)
    end.

%% The OTP applications in `Required' and everything they depend on, sorted.
%% Applications that are not part of the OTP installation are left out.
-spec otp_apps(Required :: [atom()]) -> [atom()].
otp_apps(Required) ->
    closure(Required, #{}).

closure([], Seen) ->
    lists:sort(maps:keys(Seen));
closure([App | Rest], Seen) when is_map_key(App, Seen) ->
    closure(Rest, Seen);
closure([App | Rest], Seen) ->
    case app_file(App) of
        {ok, Props} ->
            closure(requirements(Props) ++ Rest, Seen#{App => true});
        error ->
            closure(Rest, Seen)
    end.

requirements(Props) ->
    apps(applications, Props) ++
        apps(included_applications, Props) ++
        apps(optional_applications, Props).

apps(Key, Props) ->
    case lists:keyfind(Key, 1, Props) of
        {Key, Apps} when is_list(Apps) -> [A || A <- Apps, is_atom(A)];
        _ -> []
    end.

text(Key, Props, Default) ->
    case lists:keyfind(Key, 1, Props) of
        {Key, Value} when is_list(Value) -> to_binary(Value);
        _ -> Default
    end.

texts(Key, Props, Default) ->
    case lists:keyfind(Key, 1, Props) of
        {Key, Values} when is_list(Values) -> [to_binary(V) || V <- Values, is_list(V)];
        _ -> Default
    end.

to_binary(Chars) ->
    unicode:characters_to_binary(io_lib:format("~ts", [Chars])).

app_file(App) ->
    OtpLib = code:lib_dir(),
    case code:lib_dir(App) of
        Dir when is_list(Dir) ->
            case lists:prefix(OtpLib, Dir) of
                true -> read_app_file(App, Dir);
                false -> error
            end;
        {error, _} ->
            error
    end.

read_app_file(App, Dir) ->
    case file:consult(filename:join([Dir, "ebin", atom_to_list(App) ++ ".app"])) of
        {ok, [{application, App, Props}]} when is_list(Props) -> {ok, Props};
        _ -> error
    end.

otp_component(OtpVersion) ->
    runtime_component(<<"erlang/otp">>, OtpVersion, <<"Erlang/OTP">>, OtpVersion).

erts_component(ErtsVersion, OtpVersion) ->
    runtime_component(<<"erts">>, ErtsVersion, <<"Erlang Runtime System">>, OtpVersion).

runtime_component(Name, Version, Description, OtpVersion) ->
    [
        {name, Name},
        {version, Version},
        {purl, rebar3_sbom_purl:otp_runtime(Name, Version, ?OTP_GITHUB)},
        {cpe, rebar3_sbom_cpe:cpe(<<"erlang/otp">>, OtpVersion, ?OTP_GITHUB)},
        {authors, []},
        {description, Description},
        {licenses, [<<"Apache-2.0">>]},
        {external_references, #{"vcs" => binary_to_list(?OTP_GITHUB)}},
        {dependencies, []},
        {scope, required}
    ].

app_component(App, OtpVersion) ->
    {ok, Props} = app_file(App),
    Name = atom_to_binary(App),
    Version = text(vsn, Props, OtpVersion),
    Description = text(description, Props, <<>>),
    Licenses = texts(licenses, Props, [<<"Apache-2.0">>]),
    [
        {name, Name},
        {version, Version},
        {purl, rebar3_sbom_purl:otp_runtime(Name, Version, ?OTP_GITHUB)},
        {cpe, rebar3_sbom_cpe:cpe(<<"erlang/otp">>, OtpVersion, ?OTP_GITHUB)},
        {authors, []},
        {description, Description},
        {licenses, Licenses},
        {external_references, #{"vcs" => binary_to_list(?OTP_GITHUB)}},
        {dependencies, [atom_to_binary(A) || A <- otp_apps(requirements(Props)), A =/= App]},
        {scope, required}
    ].
