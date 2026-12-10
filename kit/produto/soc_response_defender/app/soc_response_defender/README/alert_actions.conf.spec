[approved_response_disable_user]
param.user = <string>
* Account name (sAMAccountName). Empty: the user field of the finding.
param.agent = <string>
* Host name of the identity agent. Empty: identity_agent from the app configuration.
param.investigation = <string>
* Investigation ID that also gets the result note, when the finding is not linked to one.

[approved_response_enable_user]
param.user = <string>
* Account name (sAMAccountName). Empty: the user field of the finding.
param.agent = <string>
* Host name of the identity agent. Empty: identity_agent from the app configuration.
param.investigation = <string>
* Investigation ID that also gets the result note, when the finding is not linked to one.

[approved_response_quarantine_file]
param.file_path = <string>
* Full path. Empty: the file_path field of the finding.
param.agent = <string>
* Host name of the endpoint. Empty: the dest field of the finding.
param.investigation = <string>
* Investigation ID that also gets the result note, when the finding is not linked to one.

[approved_response_restore_file]
param.file_path = <string>
* Original full path. Empty: the file_path field of the finding.
param.agent = <string>
* Host name of the endpoint. Empty: the dest field of the finding.
param.investigation = <string>
* Investigation ID that also gets the result note, when the finding is not linked to one.
