use msixvc_new::header::models::XvdHeader;
use xodus::bcrypt::microsoft_public_keys_iter;

use std::path::PathBuf;
use std::process::ExitCode;
use tokio::fs::File;
use tokio::fs::OpenOptions;
use tokio::io::{AsyncRead, AsyncWriteExt};

async fn read_package_header<R: AsyncRead + Unpin>(reader: R) -> Result<XvdHeader, ()> {
    let verifier = match msixvc_new::header::read_header(reader).await {
        Ok(v) => v,
        Err(e) => {
            tracing::error!("Failed to read MSIXVC header: {e:?}");
            return Err(());
        }
    };

    let header = match verifier.unlock_any(microsoft_public_keys_iter()) {
        Some(h) => h,
        None => {
            tracing::error!("Failed to verify MSIXVC header: {verifier:?}");
            return Err(());
        }
    };

    let header = match header.parse() {
        Ok(h) => h,
        Err(e) => {
            tracing::error!("Failed to parse MSIXVC header: {e:?}");
            return Err(());
        }
    };

    Ok(header)
}

pub async fn header(path: String) -> ExitCode {
    let mut file = match File::open(path).await {
        Ok(f) => f,
        Err(e) => {
            tracing::error!("Failed to open MSIXVC file: {e:?}");
            return ExitCode::FAILURE;
        }
    };

    let Ok(header) = read_package_header(&mut file).await else {
        return ExitCode::FAILURE;
    };

    println!("header: {header:#?}");

    ExitCode::SUCCESS
}

pub async fn sections(path: String) -> ExitCode {
    let mut file = match File::open(path).await {
        Ok(f) => f,
        Err(e) => {
            tracing::error!("Failed to open MSIXVC file: {e:?}");
            return ExitCode::FAILURE;
        }
    };

    let Ok(header) = read_package_header(&mut file).await else {
        return ExitCode::FAILURE;
    };

    let layout = header.layout();

    println!("layout: {layout:#?}");

    ExitCode::SUCCESS
}

pub async fn extract_user_data(package_path: String, output_folder: String) -> ExitCode {
    let mut file = match File::open(package_path).await {
        Ok(f) => f,
        Err(e) => {
            tracing::error!("Failed to open MSIXVC file: {e:?}");
            return ExitCode::FAILURE;
        }
    };

    let output_folder = PathBuf::from(output_folder);

    if let Err(e) = tokio::fs::create_dir_all(&output_folder).await {
        tracing::error!("Failed to create dir to put user data files: {e:?}");
        return ExitCode::FAILURE;
    };

    let Ok(header) = read_package_header(&mut file).await else {
        return ExitCode::FAILURE;
    };

    let layout = header.layout();

    if let Err(e) = layout.user_data().seek_reader(&mut file).await {
        tracing::error!("Failed to seek file reader: {e:?}");
        return ExitCode::FAILURE;
    }

    let user_data = match msixvc_new::user_data::UserData::read(&mut file).await {
        Ok(user_data) => user_data,
        Err(e) => {
            tracing::error!("Failed to read user data section: {e:?}");
            return ExitCode::FAILURE;
        }
    };

    for (path, entry) in user_data.files() {
        let res = entry
            .read_async(&mut file, layout.user_data().start().to_bytes())
            .await;

        let data = match res {
            Ok(data) => data,
            Err(e) => {
                tracing::error!("Failed to read user data file: {e:?}");
                return ExitCode::FAILURE;
            }
        };

        let file_path = output_folder.join(path);
        let open_file_res = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(file_path)
            .await;

        let mut user_data_file = match open_file_res {
            Ok(file) => file,
            Err(e) => {
                tracing::error!("Failed to open new user data file: {e:?}");
                return ExitCode::FAILURE;
            }
        };

        if let Err(e) = user_data_file.write_all(&data).await {
            tracing::error!("Failed to write user data contents to file: {e:?}");
            return ExitCode::FAILURE;
        }
    }

    ExitCode::SUCCESS
}

pub async fn xvc_info(path: String) -> ExitCode {
    let mut file = match File::open(path).await {
        Ok(f) => f,
        Err(e) => {
            tracing::error!("Failed to open MSIXVC file: {e:?}");
            return ExitCode::FAILURE;
        }
    };

    let Ok(header) = read_package_header(&mut file).await else {
        return ExitCode::FAILURE;
    };

    let layout = header.layout();

    if let Err(e) = layout.xvc_info().seek_reader(&mut file).await {
        tracing::error!("Failed to seek file reader: {e:?}");
        return ExitCode::FAILURE;
    }

    let xvc_info = match msixvc_new::xvc_info::XvcInfo::read(&mut file).await {
        Ok(xvc_info) => xvc_info,
        Err(e) => {
            tracing::error!("Failed to read user data section: {e:?}");
            return ExitCode::FAILURE;
        }
    };

    println!("xvc_info: {xvc_info:#?}");

    ExitCode::SUCCESS
}
