# variables configured in form:
$siteid = $form.selectedSite.id
$sitename = $form.selectedSite.name
$folderid = $form.selectedfolder.id
$foldername = $form.selectedfolder.name
$readPermissionsAdd = $form.dualListRead.leftToRight
$readPermissionsRemove = $form.dualListRead.rightToLeft
$writePermissionsAdd = $form.dualListWrite.leftToRight
$writePermissionsRemove = $form.dualListWrite.rightToLeft

# Global variables
# Outcommented as these are set from Global Variables
# $EntraIdTenantId = ""
# $EntraIdAppId = ""
# $EntraIdCertificateBase64String = ""
# $EntraIdCertificatePassword = ""

# Local variables
$baseGraphUri = "https://graph.microsoft.com"

# Enable TLS1.2
[System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor [System.Net.SecurityProtocolType]::Tls12

# Set debug logging
$VerbosePreference = "SilentlyContinue"
$InformationPreference = "Continue"
$WarningPreference = "Continue"

#region functions
function Resolve-MicrosoftGraphAPIError {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [object]
        $ErrorObject
    )
    process {
        $httpErrorObj = [PSCustomObject]@{
            ScriptLineNumber = $ErrorObject.InvocationInfo.ScriptLineNumber
            Line             = $ErrorObject.InvocationInfo.Line
            ErrorDetails     = $ErrorObject.Exception.Message
            FriendlyMessage  = $ErrorObject.Exception.Message
        }
        if (-not [string]::IsNullOrEmpty($ErrorObject.ErrorDetails.Message)) {
            $httpErrorObj.ErrorDetails = $ErrorObject.ErrorDetails.Message
        }
        elseif ($ErrorObject.Exception.GetType().FullName -eq 'System.Net.WebException') {
            if ($null -ne $ErrorObject.Exception.Response) {
                $streamReaderResponse = [System.IO.StreamReader]::new($ErrorObject.Exception.Response.GetResponseStream()).ReadToEnd()
                if (-not [string]::IsNullOrEmpty($streamReaderResponse)) {
                    $httpErrorObj.ErrorDetails = $streamReaderResponse
                }
            }
        }
        try {
            $errorDetailsObject = ($httpErrorObj.ErrorDetails | ConvertFrom-Json -ErrorAction Stop)
            if ($errorDetailsObject.error_description) {
                $httpErrorObj.FriendlyMessage = $errorDetailsObject.error_description
            }
            elseif ($errorDetailsObject.error.message) {
                $httpErrorObj.FriendlyMessage = "$($errorDetailsObject.error.code): $($errorDetailsObject.error.message)"
            }
            elseif ($errorDetailsObject.error.details.message) {
                $httpErrorObj.FriendlyMessage = "$($errorDetailsObject.error.details.code): $($errorDetailsObject.error.details.message)"
            }
            else {
                $httpErrorObj.FriendlyMessage = $httpErrorObj.ErrorDetails
            }
        }
        catch {
            $httpErrorObj.FriendlyMessage = $httpErrorObj.ErrorDetails
        }
        Write-Output $httpErrorObj
    }
}


function Get-MSEntraAccessToken {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateNotNull()]
        $Certificate,
        
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]
        $AppId,
        
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]
        $TenantId,
        
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]
        $Resource
    )
    try {
        # Get the DER encoded bytes of the certificate
        $derBytes = $Certificate.RawData

        # Compute the SHA-256 hash of the DER encoded bytes
        $sha256 = [System.Security.Cryptography.SHA256]::Create()
        $hashBytes = $sha256.ComputeHash($derBytes)
        $base64Thumbprint = [System.Convert]::ToBase64String($hashBytes).Replace('+', '-').Replace('/', '_').Replace('=', '')

        # Create a JWT (JSON Web Token) header
        $header = @{
            'alg'      = 'RS256'
            'typ'      = 'JWT'
            'x5t#S256' = $base64Thumbprint
        } | ConvertTo-Json
        $base64Header = [System.Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($header))

        # Calculate the Unix timestamp (seconds since 1970-01-01T00:00:00Z) for 'exp', 'nbf' and 'iat'
        $currentUnixTimestamp = [math]::Round(((Get-Date).ToUniversalTime() - ([datetime]'1970-01-01T00:00:00Z').ToUniversalTime()).TotalSeconds)

        # Create a JWT payload
        $payload = [Ordered]@{
            'iss' = "$($AppId)"
            'sub' = "$($AppId)"
            'aud' = "https://login.microsoftonline.com/$($TenantId)/oauth2/token"
            'exp' = ($currentUnixTimestamp + 3600) # Expires in 1 hour
            'nbf' = ($currentUnixTimestamp - 300) # Not before 5 minutes ago
            'iat' = $currentUnixTimestamp
            'jti' = [Guid]::NewGuid().ToString()
        } | ConvertTo-Json
        $base64Payload = [System.Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($payload)).Replace('+', '-').Replace('/', '_').Replace('=', '')

        # Extract the private key from the certificate
        if (-not $Certificate.HasPrivateKey -or -not $Certificate.PrivateKey) {
            throw "The certificate does not have a private key."
        }
        $rsaPrivate = $Certificate.PrivateKey
        $rsa = [System.Security.Cryptography.RSACryptoServiceProvider]::new()
        $rsa.ImportParameters($rsaPrivate.ExportParameters($true))

        # Sign the JWT
        $signatureInput = "$base64Header.$base64Payload"
        $signature = $rsa.SignData([Text.Encoding]::UTF8.GetBytes($signatureInput), 'SHA256')
        $base64Signature = [System.Convert]::ToBase64String($signature).Replace('+', '-').Replace('/', '_').Replace('=', '')

        # Create the JWT token
        $jwtToken = "$($base64Header).$($base64Payload).$($base64Signature)"

        $createEntraAccessTokenBody = @{
            grant_type            = 'client_credentials'
            client_id             = $AppId
            client_assertion_type = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer'
            client_assertion      = $jwtToken
            resource              = 'https://graph.microsoft.com'
            #scope                 = "$resource/.default"
        }

        $createEntraAccessTokenSplatParams = @{
            Uri         = "https://login.microsoftonline.com/$($TenantId)/oauth2/token"
            Body        = $createEntraAccessTokenBody
            Method      = 'POST'
            ContentType = 'application/x-www-form-urlencoded'
            Verbose     = $false
            ErrorAction = 'Stop'
        }

        $createEntraAccessTokenResponse = Invoke-RestMethod @createEntraAccessTokenSplatParams
        Write-Output $createEntraAccessTokenResponse.access_token
    }
    catch {
        $PSCmdlet.ThrowTerminatingError($_)
    }
}

function Get-MSEntraCertificate {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]
        $CertificateBase64String,
        
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]
        $CertificatePassword
    )
    try {
        $rawCertificate = [system.convert]::FromBase64String($CertificateBase64String)
        $certificate = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($rawCertificate, $CertificatePassword, [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::Exportable)
        Write-Output $certificate
    }
    catch {
        $PSCmdlet.ThrowTerminatingError($_)
    }
}

try {

    # Convert base64 certificate string to certificate object
    $actionMessage = "converting base64 certificate string to certificate object"
    $certificate = Get-MSEntraCertificate -CertificateBase64String $EntraIdCertificateBase64String -CertificatePassword $EntraIdCertificatePassword
    Write-Verbose "Converted base64 certificate string to certificate object"

    # Create access token
    $actionMessage = "creating access token"
    $entraToken = Get-MSEntraAccessToken -Certificate $certificate -AppId $EntraIdAppId -TenantId $EntraIdTenantId -Resource $SharePointBaseUrl 
    Write-Verbose "Created access token"

    # Create headers
    $actionMessage = "creating headers"
    $headers = @{
        "Authorization"    = "Bearer $($entraToken)"            
        "Accept"           = "application/json"
        "Content-Type"     = "application/json"
        "ConsistencyLevel" = "eventual" # Needed to filter on specific attributes (https://docs.microsoft.com/en-us/graph/aad-advanced-queries)
    }
    Write-Verbose "Created headers"
    $searchUri = $baseGraphUri + "/v1.0/groups" + '?$select=id,description,displayname' + '&$top=999'

    $entraIDGroupsResponse = Invoke-RestMethod -Uri $searchUri -Method Get -Headers $headers -Verbose:$false
    
    $entraIDGroups = $entraIDGroupsResponse.value
    while (![string]::IsNullOrEmpty($entraIDGroupsResponse.'@odata.nextLink')) {
        $entraIDGroupsResponse = Invoke-RestMethod -Uri $entraIDGroupsResponse.'@odata.nextLink' -Method Get -Headers $headers -Verbose:$false
        $entraIDGroups += $entraIDGroupsResponse.value
    }  
    $entraIDGroups = $entraIDGroups | Sort-Object -Property displayname    
         
}
catch {
    $errorDetailsMessage = ($_.ErrorDetails.Message | ConvertFrom-Json).error.message
    Write-Error ("Error searching for EntraID Groups. Error: $($_.Exception.Message)" + $errorDetailsMessage)

    $Log = @{
        Action            = "Undefined" # optional. ENUM (undefined = default) 
        System            = "Sharepoint" # optional (free format text) 
        Message           = "Error searching for EntraID Groups. Error: $($_.Exception.Message)" + $errorDetailsMessage # required (free format text) 
        IsError           = $true # optional. Elastic reporting purposes only. (default = $false. $true = Executed action returned an error) 
        TargetDisplayName = $sitename # optional (free format text) 
        TargetIdentifier  = $newfoldername # optional (free format text) 
    }

    #send result back  
    Write-Information -Tags "Audit" -MessageData $log
}

$grantedWrite = ((Invoke-RestMethod -Uri ($baseGraphUri + "/v1.0/sites/$siteid/drive/items/$folderid/permissions") -Method Get -Headers $headers -Verbose:$false).Value | Where-Object { $_.roles -contains "Write" }).GrantedTo
$grantedRead = ((Invoke-RestMethod -Uri ($baseGraphUri + "/v1.0/sites/$siteid/drive/items/$folderid/permissions") -Method Get -Headers $headers -Verbose:$false).Value | Where-Object { $_.roles -contains "Read" }).GrantedTo

$assignedWrite = foreach ($granted in $grantedWrite) {
    $entraIDGroups | Where-Object { $granted.User.id -eq $_.id -and $_.description -match $folderid } | Select-Object id, description, displayname
}
$assignedRead = foreach ($granted in $grantedRead) {
    $entraIDGroups | Where-Object { $granted.User.id -eq $_.id -and $_.description -match $folderid } | Select-Object id, description, displayname
}

$groupreadfound = $false

$mailnick = $sitename + "_" + $foldername
$mailnick = $mailnick -replace " ", "_"
$bodygroupread = @{
    "description"     = "$folderid - READ"
    "displayName"     = "Read Group for Site $sitename and folder $foldername"
    "mailEnabled"     = $false
    "mailNickName"    = $mailnick + "_read"
    "securityEnabled" = $true
}

if (($assignedRead | Measure-Object).Count -eq 0) {
    $readcreated = $false
    try {        
        $actionMessage = "creating group with read permissions"
        $aread = Invoke-RestMethod -uri "$baseGraphUri/v1.0/groups" -Method POST -body ($bodygroupread | ConvertTo-Json) -Headers $headers
        Write-Information "Read Group created for folder"

        $Log = @{
            Action            = "CreateResource" # optional. ENUM (undefined = default) 
            System            = "Sharepoint" # optional (free format text) 
            Message           = "Successfully created read group for folder:  [$($foldername)]" # required (free format text) 
            IsError           = $false # optional. Elastic reporting purposes only. (default = $false. $true = Executed action returned an error) 
            TargetDisplayName = $sitename # optional (free format text) 
            TargetIdentifier  = $newfoldername # optional (free format text) 
        }
        #send result back  
        Write-Information -Tags "Audit" -MessageData $log

        $readcreated = $true
    }
    catch {
        Write-Error "Failed Create Read Group for $folderid"

        $Log = @{
            Action            = "CreateResource" # optional. ENUM (undefined = default) 
            System            = "Sharepoint" # optional (free format text) 
            Message           = "Failed Create Read Group for $folderid" # required (free format text) 
            IsError           = $true # optional. Elastic reporting purposes only. (default = $false. $true = Executed action returned an error) 
            TargetDisplayName = $sitename # optional (free format text) 
            TargetIdentifier  = $folderid # optional (free format text) 
        }
        #send result back  
        Write-Information -Tags "Audit" -MessageData $log
    }
    
    if ($readcreated) {
        for ($i = 0; $i -lt 20; $i++) {    
            try {
                $bodyinviteread = @{
                    "requireSignIn"  = $true
                    "sendInvitation" = $false
                    "roles"          = @("read")
                    "recipients"     = @(@{"objectId" = "$($aread.id)" })
                }
                $null = Invoke-RestMethod -uri "$baseGraphUri/v1.0/sites/$siteid/drive/items/$folderid/invite" -Method POST -body ($bodyinviteread | ConvertTo-Json) -Headers $headers
                
                Write-Information "Read Group invited to folder"
                $Log = @{
                    Action            = "CreateResource" # optional. ENUM (undefined = default) 
                    System            = "Sharepoint" # optional (free format text) 
                    Message           = "Read Group invited to folder:  [$($foldername)]" # required (free format text) 
                    IsError           = $false # optional. Elastic reporting purposes only. (default = $false. $true = Executed action returned an error) 
                    TargetDisplayName = $sitename # optional (free format text) 
                    TargetIdentifier  = $newfoldername # optional (free format text) 
                }
                #send result back  
                Write-Information -Tags "Audit" -MessageData $log
                break
            
            }
            catch {
                Start-Sleep -Seconds 20
            }
        }
    }
}
else {
    $aread = $assignedRead
    $groupreadfound = $true
}
$groupwritefound = $false

$mailnick = $sitename + "_" + $foldername
$mailnick = $mailnick -replace " ", "_"
$bodygroupwrite = @{
    "description"     = "$folderid - WRITE"
    "displayName"     = "Write Group for Site $sitename and folder $foldername"
    "mailEnabled"     = $false
    "mailNickName"    = $mailnick + "_write"
    "securityEnabled" = $true
}

if (($assignedWrite | Measure-Object).Count -eq 0) {
    $writecreated = $false
    try {        
        $actionMessage = "creating group with write permissions"
        $awrite = Invoke-RestMethod -uri "$baseGraphUri/v1.0/groups" -Method POST -body ($bodygroupwrite | ConvertTo-Json) -Headers $headers
        Write-Information "Write Group created for folder"

        $Log = @{
            Action            = "CreateResource" # optional. ENUM (undefined = default) 
            System            = "Sharepoint" # optional (free format text) 
            Message           = "Successfully created write group for folder:  [$($foldername)]" # required (free format text) 
            IsError           = $false # optional. Elastic reporting purposes only. (default = $false. $true = Executed action returned an error) 
            TargetDisplayName = $sitename # optional (free format text) 
            TargetIdentifier  = $newfoldername # optional (free format text) 
        }
        #send result back  
        Write-Information -Tags "Audit" -MessageData $log

        $writecreated = $true
    }
    catch {
        Write-Error "Failed Create Write Group for $folderid"

        $Log = @{
            Action            = "CreateResource" # optional. ENUM (undefined = default) 
            System            = "Sharepoint" # optional (free format text) 
            Message           = "Failed Create Write Group for $folderid" # required (free format text) 
            IsError           = $true # optional. Elastic reporting purposes only. (default = $false. $true = Executed action returned an error) 
            TargetDisplayName = $sitename # optional (free format text) 
            TargetIdentifier  = $folderid # optional (free format text) 
        }
        #send result back  
        Write-Information -Tags "Audit" -MessageData $log
    }
    
    if ($writecreated) {
        for ($i = 0; $i -lt 20; $i++) {    
            try {                
                $bodyinvitewrite = @{
                    "requireSignIn"  = $true
                    "sendInvitation" = $false
                    "roles"          = @("write")
                    "recipients"     = @(@{"objectId" = "$($awrite.id)" })
                }
                $null = Invoke-RestMethod -uri "$baseGraphUri/v1.0/sites/$siteid/drive/items/$folderid/invite" -Method POST -body ($bodyinvitewrite | ConvertTo-Json) -Headers $headers
                
                Write-Information "Write Group invited to folder"
                $Log = @{
                    Action            = "CreateResource" # optional. ENUM (undefined = default) 
                    System            = "Sharepoint" # optional (free format text) 
                    Message           = "Write Group invited to folder:  [$($foldername)]" # required (free format text) 
                    IsError           = $false # optional. Elastic reporting purposes only. (default = $false. $true = Executed action returned an error) 
                    TargetDisplayName = $sitename # optional (free format text) 
                    TargetIdentifier  = $newfoldername # optional (free format text) 
                }
                #send result back  
                Write-Information -Tags "Audit" -MessageData $log
                break
            }
            catch {
                Start-Sleep -Seconds 20
            }
        }
    }
}
else {
    $awrite = $assignedWrite
    $groupwritefound = $true
}

if ($groupreadfound) {   
    if ($null -ne $readPermissionsAdd) {
        $actionMessage = "adding read permissions"
        try {
            foreach ($user in $readPermissionsAdd) {  
                $addGroupMembershipUri = $baseGraphUri + "/v1.0/groups/$($aread.id)/members" + '/$ref'
                $body = @{ "@odata.id" = "https://graph.microsoft.com/v1.0/users/$($user.id)" } | ConvertTo-Json -Depth 10
    
                $response = Invoke-RestMethod -Method POST -Uri $addGroupMembershipUri -Body $body -Headers $headers -Verbose:$false                
            }
    
            Write-Information "Finished adding EntraID users [$($readPermissionsAdd | ConvertTo-Json)] to EntraID group [$($bodygroupread.displayName)]"
            $Log = @{
                Action            = "GrantMembership" # optional. ENUM (undefined = default) 
                System            = "Sharepoint" # optional (free format text) 
                Message           = "Finished adding EntraID users [$($readPermissionsAdd | ConvertTo-Json)] to EntraID group [$($bodygroupread.displayName)]" # required (free format text) 
                IsError           = $false # optional. Elastic reporting purposes only. (default = $false. $true = Executed action returned an error) 
                TargetDisplayName = $sitename # optional (free format text) 
                TargetIdentifier  = $foldername # optional (free format text) 
            }
            #send result back  
            Write-Information -Tags "Audit" -MessageData $log
        }
        catch {
            $ex = $PSItem
            if ($($ex.Exception.GetType().FullName -eq 'Microsoft.PowerShell.Commands.HttpResponseException') -or
                $($ex.Exception.GetType().FullName -eq 'System.Net.WebException')) {
                $errorObj = Resolve-MicrosoftGraphAPIError -ErrorObject $ex
                $auditMessage = "Error $($actionMessage). Error: $($errorObj.FriendlyMessage)"
                $warningMessage = "Error at Line [$($errorObj.ScriptLineNumber)]: $($errorObj.Line). Error: $($errorObj.ErrorDetails)"
            }
            else {
                $auditMessage = "Error $($actionMessage). Error: $($ex.Exception.Message)"
                $warningMessage = "Error at Line [$($ex.InvocationInfo.ScriptLineNumber)]: $($ex.InvocationInfo.Line). Error: $($ex.Exception.Message)"
            }

            if ($auditMessage -like "*One or more added object references already exist for the following modified properties: 'members'*") {
                $Log = @{
                    Action            = "GrantMembership" # optional. ENUM (undefined = default) 
                    System            = "Sharepoint" # optional (free format text) 
                    Message           = "Skipped $($actionMessage). Reason: User is already member of this group." # required (free format text) 
                    IsError           = $false # optional. Elastic reporting purposes only. (default = $false. $true = Executed action returned an error) 
                    TargetDisplayName = $user.displayName # optional (free format text)
                    TargetIdentifier  = $user.id # optional (free format text)
                }
                Write-Information -Tags "Audit" -MessageData $log
            }
            else {
                $Log = @{
                    Action            = "GrantMembership" # optional. ENUM (undefined = default) 
                    System            = "Sharepoint" # optional (free format text) 
                    Message           = "Could not add EntraID users [$($readPermissionsAdd | ConvertTo-Json)] to EntraID group [$($bodygroupread.displayName)]. Error: $($_.Exception.Message)" # required (free format text) 
                    IsError           = $true # optional. Elastic reporting purposes only. (default = $false. $true = Executed action returned an error) 
                    TargetDisplayName = $sitename # optional (free format text) 
                    TargetIdentifier  = $newfoldername # optional (free format text) 
                }
                Write-Information -Tags "Audit" -MessageData $log
                Write-Warning $warningMessage
                Write-Error $auditMessage
            }            
        }
    }
    if ($null -ne $readPermissionsRemove) {
        $actionMessage = "removing read permissions"
        try {
            foreach ($user in $readPermissionsRemove) {                
                $removeGroupMembershipUri = $baseGraphUri + "/v1.0/groups/$($aread.id)/members/$($user.id)" + '/$ref'
                
                $null = Invoke-RestMethod -Method DELETE -Uri $removeGroupMembershipUri -Headers $headers -Verbose:$false
            }
    
            Write-Information "Finished removing EntraID users [$($readPermissionsRemove | ConvertTo-Json)] from EntraID group [$($bodygroupread.displayName)]"

            $Log = @{
                Action            = "RevokeMembership" # optional. ENUM (undefined = default) 
                System            = "Sharepoint" # optional (free format text) 
                Message           = "Finished removing EntraID users [$($readPermissionsRemove | ConvertTo-Json)] from EntraID group [$($bodygroupread.displayName)]" # required (free format text) 
                IsError           = $false # optional. Elastic reporting purposes only. (default = $false. $true = Executed action returned an error) 
                TargetDisplayName = $sitename # optional (free format text) 
                TargetIdentifier  = $foldername # optional (free format text) 
            }
            #send result back  
            Write-Information -Tags "Audit" -MessageData $log
        
        }
        catch {
             $ex = $PSItem
            if ($($ex.Exception.GetType().FullName -eq 'Microsoft.PowerShell.Commands.HttpResponseException') -or
                $($ex.Exception.GetType().FullName -eq 'System.Net.WebException')) {
                $errorObj = Resolve-MicrosoftGraphAPIError -ErrorObject $ex
                $auditMessage = "Error $($actionMessage). Error: $($errorObj.FriendlyMessage)"
                $warningMessage = "Error at Line [$($errorObj.ScriptLineNumber)]: $($errorObj.Line). Error: $($errorObj.ErrorDetails)"
            }
            else {
                $auditMessage = "Error $($actionMessage). Error: $($ex.Exception.Message)"
                $warningMessage = "Error at Line [$($ex.InvocationInfo.ScriptLineNumber)]: $($ex.InvocationInfo.Line). Error: $($ex.Exception.Message)"
            }

            if ($auditMessage -like "*ResourceNotFound*" -and $auditMessage -like "*$($group.id)*") {
                $Log = @{
                    Action            = "RevokeMembership" # optional. ENUM (undefined = default) 
                    System            = "Sharepoint" # optional (free format text) 
                    Message           = "Skipped $($actionMessage). Reason: User is already no longer member or this group no longer exists." # required (free format text) 
                    IsError           = $false # optional. Elastic reporting purposes only. (default = $false. $true = Executed action returned an error) 
                    TargetDisplayName = $user.displayName # optional (free format text)
                    TargetIdentifier  = $user.id # optional (free format text)
                }
                Write-Information -Tags "Audit" -MessageData $log
            }
            else {
                $Log = @{
                    Action            = "RevokeMembership" # optional. ENUM (undefined = default) 
                    System            = "Sharepoint" # optional (free format text) 
                    Message           = "Could not remove EntraID users [$($readPermissionsRemove | ConvertTo-Json)] from EntraID group [$($bodygroupread.displayName)]. Error: $($_.Exception.Message)" # required (free format text) 
                    IsError           = $true # optional. Elastic reporting purposes only. (default = $false. $true = Executed action returned an error) 
                    TargetDisplayName = $sitename # optional (free format text) 
                    TargetIdentifier  = $newfoldername # optional (free format text) 
                }
                Write-Information -Tags "Audit" -MessageData $log
                Write-Warning $warningMessage
                Write-Error $auditMessage
            }
        }
    }    
}
if ($groupwritefound) {   
    if ($null -ne $writePermissionsAdd) {
        $actionMessage = "adding write permissions"
        try {
            foreach ($user in $writePermissionsAdd) {                
                $addGroupMembershipUri = $baseGraphUri + "/v1.0/groups/$($awrite.id)/members" + '/$ref'
                $body = @{ "@odata.id" = "$baseGraphUri/v1.0/users/$($user.id)" } | ConvertTo-Json -Depth 10
    
                $response = Invoke-RestMethod -Method POST -Uri $addGroupMembershipUri -Body $body -Headers $headers -Verbose:$false
            }
    
            Write-Information "Finished adding EntraID users [$($writePermissionsAdd | ConvertTo-Json)] to EntraID group [$($bodygroupwrite.displayName)]"
            
            $Log = @{
                Action            = "GrantMembership" # optional. ENUM (undefined = default) 
                System            = "Sharepoint" # optional (free format text) 
                Message           = "Finished adding EntraID users [$($writePermissionsAdd | ConvertTo-Json)] to EntraID group [$($bodygroupwrite.displayName)]" # required (free format text) 
                IsError           = $false # optional. Elastic reporting purposes only. (default = $false. $true = Executed action returned an error) 
                TargetDisplayName = $sitename # optional (free format text) 
                TargetIdentifier  = $foldername # optional (free format text) 
            }
            #send result back  
            Write-Information -Tags "Audit" -MessageData $log
        
        }
        catch {
            $ex = $PSItem
            if ($($ex.Exception.GetType().FullName -eq 'Microsoft.PowerShell.Commands.HttpResponseException') -or
                $($ex.Exception.GetType().FullName -eq 'System.Net.WebException')) {
                $errorObj = Resolve-MicrosoftGraphAPIError -ErrorObject $ex
                $auditMessage = "Error $($actionMessage). Error: $($errorObj.FriendlyMessage)"
                $warningMessage = "Error at Line [$($errorObj.ScriptLineNumber)]: $($errorObj.Line). Error: $($errorObj.ErrorDetails)"
            }
            else {
                $auditMessage = "Error $($actionMessage). Error: $($ex.Exception.Message)"
                $warningMessage = "Error at Line [$($ex.InvocationInfo.ScriptLineNumber)]: $($ex.InvocationInfo.Line). Error: $($ex.Exception.Message)"
            }

            if ($auditMessage -like "*One or more added object references already exist for the following modified properties: 'members'*") {
                $Log = @{
                    Action            = "GrantMembership" # optional. ENUM (undefined = default) 
                    System            = "EntraID" # optional (free format text) 
                    Message           = "Skipped $($actionMessage). Reason: User is already member of this group." # required (free format text) 
                    IsError           = $false # optional. Elastic reporting purposes only. (default = $false. $true = Executed action returned an error) 
                    TargetDisplayName = $user.displayName # optional (free format text)
                    TargetIdentifier  = $user.id # optional (free format text)
                }
                Write-Information -Tags "Audit" -MessageData $log
            }
            else {
                $Log = @{
                    Action            = "GrantMembership" # optional. ENUM (undefined = default) 
                    System            = "Sharepoint" # optional (free format text) 
                    Message           = "Could not add EntraID users [$($writePermissionsAdd | ConvertTo-Json)] to EntraID group [$($bodygroupwrite.displayName)]. Error: $($_.Exception.Message)" # required (free format text) 
                    IsError           = $true # optional. Elastic reporting purposes only. (default = $false. $true = Executed action returned an error) 
                    TargetDisplayName = $sitename # optional (free format text) 
                    TargetIdentifier  = $newfoldername # optional (free format text) 
                }
                Write-Information -Tags "Audit" -MessageData $log
                Write-Warning $warningMessage
                Write-Error $auditMessage
            }
        }
    }
    if ($null -ne $writePermissionsRemove) {
        $actionMessage = "removing write permissions"
        try {
            foreach ($user in $writePermissionsRemove) {                
                $removeGroupMembershipUri = $baseGraphUri + "/v1.0/groups/$($awrite.id)/members/$($user.id)" + '/$ref'
                
                $response = Invoke-RestMethod -Method DELETE -Uri $removeGroupMembershipUri -Headers $headers -Verbose:$false
            }
    
            Write-Information "Finished removing EntraID users [$($writePermissionsRemove | ConvertTo-Json)] from EntraID group [$($bodygroupwrite.displayName)]"
        
            $Log = @{
                Action            = "RevokeMembership" # optional. ENUM (undefined = default) 
                System            = "Sharepoint" # optional (free format text) 
                Message           = "Finished removing EntraID users [$($writePermissionsRemove | ConvertTo-Json)] from EntraID group [$($bodygroupwrite.displayName)]" # required (free format text) 
                IsError           = $false # optional. Elastic reporting purposes only. (default = $false. $true = Executed action returned an error) 
                TargetDisplayName = $sitename # optional (free format text) 
                TargetIdentifier  = $foldername # optional (free format text) 
            }
            #send result back  
            Write-Information -Tags "Audit" -MessageData $log


        }
        catch {
             $ex = $PSItem
            if ($($ex.Exception.GetType().FullName -eq 'Microsoft.PowerShell.Commands.HttpResponseException') -or
                $($ex.Exception.GetType().FullName -eq 'System.Net.WebException')) {
                $errorObj = Resolve-MicrosoftGraphAPIError -ErrorObject $ex
                $auditMessage = "Error $($actionMessage). Error: $($errorObj.FriendlyMessage)"
                $warningMessage = "Error at Line [$($errorObj.ScriptLineNumber)]: $($errorObj.Line). Error: $($errorObj.ErrorDetails)"
            }
            else {
                $auditMessage = "Error $($actionMessage). Error: $($ex.Exception.Message)"
                $warningMessage = "Error at Line [$($ex.InvocationInfo.ScriptLineNumber)]: $($ex.InvocationInfo.Line). Error: $($ex.Exception.Message)"
            }

            if ($auditMessage -like "*ResourceNotFound*" -and $auditMessage -like "*$($group.id)*") {
                $Log = @{
                    Action            = "RevokeMembership" # optional. ENUM (undefined = default) 
                    System            = "Sharepoint" # optional (free format text) 
                    Message           = "Skipped $($actionMessage). Reason: User is already no longer member or this group no longer exists." # required (free format text) 
                    IsError           = $false # optional. Elastic reporting purposes only. (default = $false. $true = Executed action returned an error) 
                    TargetDisplayName = $user.displayName # optional (free format text)
                    TargetIdentifier  = $user.id # optional (free format text)
                }
                Write-Information -Tags "Audit" -MessageData $log
            }
            else {
               $Log = @{
                    Action            = "RevokeMembership" # optional. ENUM (undefined = default) 
                    System            = "Sharepoint" # optional (free format text) 
                    Message           = "Could not remove EntraID users [$($writePermissionsRemove | ConvertTo-Json)] from EntraID group [$($bodygroupwrite.displayName)]. Error: $($_.Exception.Message)" # required (free format text) 
                    IsError           = $true # optional. Elastic reporting purposes only. (default = $false. $true = Executed action returned an error) 
                    TargetDisplayName = $sitename # optional (free format text) 
                    TargetIdentifier  = $newfoldername # optional (free format text) 
                }
                Write-Information -Tags "Audit" -MessageData $log
                Write-Warning $warningMessage
                Write-Error $auditMessage
            }
            
        }
    }
}
